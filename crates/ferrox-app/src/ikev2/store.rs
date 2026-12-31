use std::path::{Path, PathBuf};

use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};
use x509_parser::pem::Pem;

use crate::ikev2::cert::CertificateTrust;
use crate::json::Json;

const MOZILLA_PEM: &[u8] = include_bytes!("mozilla_roots.pem");
const CHROME_PEM: &[u8] = include_bytes!("chrome_roots.pem");

pub(crate) struct CertificateStore {
    trust: CertificateTrust,
}

#[allow(clippy::too_many_lines)]
impl CertificateStore {
    pub(crate) fn parse(root: &Json) -> Result<Self, String> {
        let options = match root.get("certificate") {
            None | Some(Json::Null) => None,
            Some(node @ Json::Obj(_)) => Some(node),
            Some(_) => return Err("certificate is not an object".to_owned()),
        };
        let store_name = options
            .and_then(|node| node.get("store"))
            .map(|node| match node {
                Json::Null => Ok(""),
                Json::Str(value) => Ok(value.as_str()),
                _ => Err("certificate `store` is not a string".to_owned()),
            })
            .transpose()?
            .unwrap_or("");
        let store_name = if store_name.is_empty() {
            "system"
        } else {
            store_name
        };
        match store_name {
            "system" | "mozilla" | "chrome" | "none" => {}
            other => return Err(format!("unknown certificate store: {other}")),
        }
        let inline = options
            .map(|node| listable(node, "certificate"))
            .transpose()?
            .flatten();
        let paths = options
            .map(|node| listable_paths(node, "certificate_path"))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|path| absolute(&path))
            .collect::<Vec<_>>();
        let directories = options
            .map(|node| listable_paths(node, "certificate_directory_path"))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|path| absolute(&path))
            .collect::<Vec<_>>();
        let store = Self::load(store_name, inline.as_deref(), &paths, &directories)
            .map_err(|error| format!("initializing certificate store: {error}"))?;
        Ok(Self {
            trust: CertificateTrust::from_store(store),
        })
    }

    fn load(
        store_name: &str,
        inline: Option<&str>,
        paths: &[PathBuf],
        directories: &[PathBuf],
    ) -> Result<X509Store, String> {
        let mut builder = X509StoreBuilder::new()
            .map_err(|error| format!("create certificate store: {error}"))?;
        match store_name {
            "system" => add_native(&mut builder)?,
            "mozilla" => add_pem(&mut builder, MOZILLA_PEM)
                .then_some(())
                .ok_or_else(|| "invalid Mozilla included certificate PEM".to_owned())?,
            "chrome" => add_pem(&mut builder, CHROME_PEM)
                .then_some(())
                .ok_or_else(|| "invalid Chrome included certificate PEM".to_owned())?,
            "none" => {}
            other => return Err(format!("unknown certificate store: {other}")),
        }
        if let Some(inline) = inline.filter(|value| !value.is_empty())
            && !add_pem(&mut builder, inline.as_bytes())
        {
            return Err("invalid certificate PEM strings".to_owned());
        }
        for path in paths {
            let content = std::fs::read(path).map_err(|error| error.to_string())?;
            if !add_pem(&mut builder, &content) {
                return Err(format!("invalid certificate PEM file: {}", path.display()));
            }
        }
        let mut first_error = None;
        for directory in directories {
            let entries = match std::fs::read_dir(directory) {
                Ok(entries) => entries,
                Err(error) => {
                    if first_error.is_none() && error.kind() != std::io::ErrorKind::NotFound {
                        first_error = Some(format!(
                            "invalid certificate directory: {}: {error}",
                            directory.display()
                        ));
                    }
                    continue;
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if same_dir_symlink(&path) {
                    continue;
                }
                let Ok(content) = std::fs::read(&path) else {
                    continue;
                };
                let _ = add_pem(&mut builder, &content);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(builder.build())
    }

    pub(crate) fn trust(&self) -> CertificateTrust {
        self.trust.clone()
    }
}

fn absolute(path: &str) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn listable(options: &Json, key: &str) -> Result<Option<String>, String> {
    match options.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(value)) => Ok((!value.is_empty()).then(|| value.clone())),
        Some(Json::Arr(values)) => {
            let mut text = String::new();
            for (index, value) in values.iter().enumerate() {
                let Some(value) = value.as_str() else {
                    return Err(format!("certificate `{key}` contains a non-string"));
                };
                if index != 0 {
                    text.push('\n');
                }
                text.push_str(value);
            }
            Ok((!text.is_empty()).then_some(text))
        }
        Some(_) => Err(format!(
            "certificate `{key}` is not a string or string array"
        )),
    }
}

fn listable_paths(options: &Json, key: &str) -> Result<Vec<String>, String> {
    match options.get(key) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Str(value)) => Ok(if value.is_empty() {
            Vec::new()
        } else {
            vec![value.clone()]
        }),
        Some(Json::Arr(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("certificate `{key}` contains a non-string"))
            })
            .collect(),
        Some(_) => Err(format!(
            "certificate `{key}` is not a string or string array"
        )),
    }
}

fn same_dir_symlink(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.file_type().is_symlink() {
        return false;
    }
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    let target = target.to_string_lossy();
    !target.contains('/')
}

fn add_native(builder: &mut X509StoreBuilder) -> Result<(), String> {
    let result = rustls_native_certs::load_native_certs();
    let mut added = false;
    for certificate in result.certs {
        if let Ok(certificate) = X509::from_der(certificate.as_ref()) {
            let _ = builder.add_cert(&certificate);
            added = true;
        }
    }
    if !added {
        builder
            .set_default_paths()
            .map_err(|error| format!("load system certificate store: {error}"))?;
    }
    Ok(())
}

fn add_pem(builder: &mut X509StoreBuilder, pem: &[u8]) -> bool {
    let mut added = false;
    for block in Pem::iter_from_buffer(pem) {
        let Ok(block) = block else {
            continue;
        };
        if block.label != "CERTIFICATE" {
            continue;
        }
        if let Ok(certificate) = X509::from_der(&block.contents) {
            let _ = builder.add_cert(&certificate);
            added = true;
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(value: &str) -> Json {
        crate::json::parse(value).expect("json")
    }

    #[test]
    fn certificate_store_options_validate() {
        assert!(CertificateStore::parse(&root(r#"{"certificate":"none"}"#)).is_err());
        assert!(CertificateStore::parse(&root(r#"{"certificate":{"store":"unknown"}}"#)).is_err());
        assert!(
            CertificateStore::parse(&root(
                r#"{"certificate":{"store":"none","certificate":"not a pem"}}"#
            ))
            .is_err()
        );
        assert!(
            CertificateStore::parse(&root(
                r#"{"certificate":{"store":"none","certificate":[]}}"#
            ))
            .is_ok()
        );
    }
}
