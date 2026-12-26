//! Reads the matrix in `docs/matrix.md` and `upstream/pins.toml` as project state: a row is open unless its state cell — and only it — asserts implemented.

use std::path::Path;

/// How far a row's state cell says the method has got.
///
/// A refusal is not a class: xray-core is the floor, so a surface it runs and this
/// tree does not is planned work, whether the current config path refuses it or has no
/// code for it at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// The state cell asserts implemented.
    Shipped,
    /// A role, carrier or field is present and the rest is not.
    Partial,
    /// Accepted work: the row is named but not carried, including a surface whose
    /// config path currently refuses it.
    Planned,
    /// Deliberately parked until another row moves; still part of the superset.
    NotScheduled,
    /// An open row whose state cell none of the other classes describes.
    Unclassified,
}

impl Gap {
    /// The word `rows` and `next` print.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shipped => "shipped",
            Self::Partial => "partial",
            Self::Planned => "planned",
            Self::NotScheduled => "not-scheduled",
            Self::Unclassified => "unclassified",
        }
    }

    /// Lower sorts first among open rows: a half-wired row is the cheapest parity win,
    /// then a known planned surface, then an unclassified cell that needs triage.
    pub fn rank(self) -> u8 {
        match self {
            Self::Partial => 0,
            Self::Planned => 1,
            Self::Unclassified => 2,
            Self::NotScheduled => 3,
            Self::Shipped => 4,
        }
    }

    /// Whether the advisor may draw this row without being asked for it by name.
    pub fn is_drawable(self) -> bool {
        self != Self::NotScheduled
    }
}

/// One row of the connection-method matrix (`docs/matrix.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodRow {
    /// The table letter, `A` through `U`.
    pub section: char,
    /// The `#` cell, the row's stable number across the whole matrix.
    pub index: String,
    /// The method name as written, minus Markdown emphasis and links.
    pub method: String,
    /// The state cell, the verdict text that decides open versus done.
    pub state: String,
    /// Whether the state cell marks the method implemented.
    pub implemented: bool,
    /// How far the state cell says the row has got.
    pub gap: Gap,
    /// Whether the state cell says `high priority`.
    pub high_priority: bool,
    /// The doc page path if the row links one, else a suggested page for the slug.
    pub page: String,
    /// Whether `page` is the row's own link (live surface to finish) or only the slug's suggestion (greenfield).
    pub real_page: bool,
    /// The row's raw Markdown line, every column — the surface a reference's name or topic is matched against.
    pub text: String,
}

impl MethodRow {
    /// The ledger key: table letter plus row number, unique across the matrix.
    pub fn key(&self) -> String {
        format!("{}{}", self.section, self.index)
    }
}

const CLAUSE_SEPARATORS: &[char] = &[',', ';', ':', '—', '–', '-', '(', ')'];
const NEGATION_SEPARATORS: &[char] = &[',', ';', '—', '–', '-', '(', ')'];

fn clause_says_with(lower: &str, phrase: &str, separators: &[char]) -> bool {
    lower.split(separators).any(|clause| {
        clause.trim_matches(|character: char| {
            character.is_whitespace() || character.is_ascii_punctuation()
        }) == phrase
    })
}

/// A half-role verdict names one role as the whole of what shipped, not as prose in a longer clause.
fn half_role(lower: &str) -> bool {
    clause_says_with(lower, "client only", CLAUSE_SEPARATORS)
        || clause_says_with(lower, "server only", CLAUSE_SEPARATORS)
}

/// A negation is the row's verdict only when it is its own clause; a colon introduces a note about it.
fn negated_verdict(lower: &str, phrase: &str) -> bool {
    clause_says_with(lower, phrase, NEGATION_SEPARATORS)
}

/// "refused" refuses the row only as the verdict's opening word, not when a shipped detail mentions it.
fn refused_verdict(lower: &str) -> bool {
    let clause = lower.split(CLAUSE_SEPARATORS).next().unwrap_or(lower);
    let clause = clause.trim_matches(|character: char| {
        character.is_whitespace() || character.is_ascii_punctuation()
    });
    clause == "refused" || clause.starts_with("refused ")
}

/// A state cell's gap class, split from [`is_implemented`] so an open row still says why it is open.
pub fn gap_of(state: &str) -> Gap {
    let lower = state.to_ascii_lowercase();
    if lower.contains("not-scheduled") || lower.contains("not scheduled") {
        return Gap::NotScheduled;
    }
    if lower.contains("partial") || lower.contains("not carried") || half_role(&lower) {
        return Gap::Partial;
    }
    if is_implemented(state) {
        return Gap::Shipped;
    }
    if lower.contains("planned")
        || refused_verdict(&lower)
        || lower.contains("not implemented")
        || lower.contains("not parsed")
        || lower.contains("not yet")
        || lower.contains("not fully")
        || negated_verdict(&lower, "not in tree")
        || lower.contains("unimplemented")
    {
        return Gap::Planned;
    }
    Gap::Unclassified
}

/// One pinned reference in `upstream/pins.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// The `[sources.<name>]` key.
    pub name: String,
    /// The repository URL.
    pub repo: String,
    /// Whether a suite from this pin runs against a Ferrox binary in CI.
    pub test_enabled: bool,
    /// A core reference: listed for every row, because comparing it is nearly always worth the read.
    pub always: bool,
    /// Lowercased keywords that make this pin relevant to a row mentioning them.
    pub topics: Vec<String>,
}

impl Pin {
    /// Whether this pin belongs in `{references}` for one row; `row` must already be lowercased.
    pub fn relevant_to(&self, row: &str) -> bool {
        self.always
            || row.contains(&self.name.to_ascii_lowercase())
            || self.topics.iter().any(|topic| row.contains(topic))
    }
}

/// A free function so a test asks the reader's question against a made-up cell, without fabricating a row.
pub fn is_implemented(state: &str) -> bool {
    let lower = state.to_ascii_lowercase();
    let negated = lower.contains("planned")
        || lower.contains("partial")
        || lower.contains("not carried")
        || lower.contains("not parsed")
        || lower.contains("not implemented")
        || lower.contains("unimplemented")
        || lower.contains("not yet")
        || lower.contains("not fully")
        || lower.contains("not-scheduled")
        || lower.contains("not scheduled")
        || negated_verdict(&lower, "not in tree")
        || half_role(&lower)
        || refused_verdict(&lower);
    if negated {
        return false;
    }
    if lower.contains("implemented") {
        return true;
    }
    if lower.contains("in tree") {
        return true;
    }
    // `both roles` with no negation reads as shipped even without the word "implemented", as in two prose table-A rows.
    lower.contains("both roles")
}

fn strip_controls(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_control()).collect()
}

/// Strip the Markdown a method name is wrapped in: links become their text, emphasis and ticks drop.
fn clean_cell(cell: &str) -> String {
    let mut out = String::with_capacity(cell.len());
    let mut chars = cell.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '[' => {
                // Collect up to `]`, then skip an optional `(...)` link target.
                let mut text = String::new();
                for inner in chars.by_ref() {
                    if inner == ']' {
                        break;
                    }
                    text.push(inner);
                }
                if chars.peek() == Some(&'(') {
                    for inner in chars.by_ref() {
                        if inner == ')' {
                            break;
                        }
                    }
                }
                out.push_str(&text);
            }
            '\\' if chars.peek() == Some(&'|') => {
                chars.next();
                out.push('|');
            }
            '*' | '`' => {}
            other if !other.is_control() => out.push(other),
            _ => {}
        }
    }
    out.trim().to_owned()
}

/// Split a Markdown table row into cells, dropping the empties the outer pipes create.
/// A `\|` is cell content, not a separator: the matrix uses it for a literal pipe.
fn cells(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut escaped = false;
    for character in line
        .trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .chars()
    {
        if escaped {
            if character != '|' {
                cell.push('\\');
            }
            cell.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '|' => {
                cells.push(cell.trim().to_owned());
                cell.clear();
            }
            other => cell.push(other),
        }
    }
    if escaped {
        cell.push('\\');
    }
    cells.push(cell.trim().to_owned());
    cells
}

fn doc_page(line: &str) -> Option<String> {
    let start = line.find("](docs/function/")? + 2;
    let rest = &line[start..];
    let end = rest.find(')')?;
    Some(rest[..end].to_owned())
}

/// Lowercase hyphenated slug for a suggested page path; runs of non-alphanumerics collapse to one dash.
fn slugify_method(method: &str) -> String {
    let mut slug = String::with_capacity(method.len());
    let mut pending_dash = false;
    for character in method.chars() {
        if character.is_ascii_alphanumeric() {
            if pending_dash && !slug.is_empty() {
                slug.push('-');
            }
            pending_dash = false;
            slug.push(character.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_owned();
    if slug.is_empty() {
        "method".to_owned()
    } else {
        slug
    }
}

/// The text after an ATX heading marker, empty or separated by a space or tab, or `None` when the line is not that heading.
fn heading_text<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.strip_prefix(marker)
        .filter(|rest| rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t'))
}

/// Read the matrix; empty when `docs/matrix.md` cannot be read, and only numeric rows under a `### <Letter>` heading count.
pub fn read_methods(root: &Path) -> Vec<MethodRow> {
    let Ok(text) = std::fs::read_to_string(root.join(crate::MATRIX_RELATIVE)) else {
        return Vec::new();
    };
    methods_from_text(&text)
}

/// The matrix reader split out of the file read, so it can be tested on a fixture.
pub fn methods_from_text(text: &str) -> Vec<MethodRow> {
    let mut rows = Vec::new();
    let mut section: Option<char> = None;
    let mut fence: Option<(char, usize)> = None;
    for line in text.lines() {
        if let Some((marker, width)) = fence {
            if crate::markdown::closes_fence(line, marker, width) {
                fence = None;
            }
            continue;
        }
        if let Some(open) = crate::markdown::opens_fence(line) {
            fence = Some(open);
            continue;
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        if heading_text(trimmed, "##").is_some() {
            section = None;
            continue;
        }
        if let Some(rest) = heading_text(trimmed, "###") {
            // `### A — proxy protocols` — one letter, then a separator; prose headings are not sections.
            let rest = rest.trim();
            let mut chars = rest.chars();
            let first = chars.next();
            let next = chars.next();
            section = match first {
                Some(letter)
                    if letter.is_ascii_uppercase()
                        && next.is_none_or(|next| !next.is_ascii_alphanumeric() && next != '_') =>
                {
                    Some(letter)
                }
                _ => None,
            };
            continue;
        }
        if trimmed.starts_with("| # |") || trimmed.starts_with("|#|") {
            continue;
        }
        // A separator row (`| --- | --- |`) or any non-table line: nothing to do.
        let Some(letter) = section else { continue };
        if !trimmed.starts_with('|') {
            continue;
        }
        let row = cells(trimmed);
        if row.iter().all(|cell| {
            !cell.is_empty()
                && cell
                    .chars()
                    .all(|character| character == '-' || character == ':')
        }) {
            continue;
        }
        let Some(first) = row.first() else { continue };
        let index = first.trim();
        // Matrix ids grow suffixes (`61b`, `71a`), so an id is alphanumeric and starts with a digit.
        if !index.starts_with(|character: char| character.is_ascii_digit())
            || !index
                .chars()
                .all(|character| character.is_ascii_alphanumeric())
        {
            continue;
        }
        let Some(name) = row.get(1) else { continue };
        let Some(state_cell) = row.get(2) else {
            continue;
        };
        let state = clean_cell(state_cell);
        let (page, real_page) = match doc_page(trimmed) {
            Some(page) => (page, true),
            None => (
                format!("docs/function/{}.md", slugify_method(&clean_cell(name))),
                false,
            ),
        };
        let method = clean_cell(name);
        if method.is_empty() {
            continue;
        }
        rows.push(MethodRow {
            section: letter,
            index: index.to_owned(),
            method,
            implemented: is_implemented(&state),
            gap: gap_of(&state),
            high_priority: state.to_ascii_lowercase().contains("high priority"),
            state,
            page,
            real_page,
            text: trimmed.to_owned(),
        });
    }
    rows
}

/// A deliberately small scan, not a TOML parser — this crate has no dependencies by design — bounded at the next `[sources.` header.
pub fn read_pins(root: &Path) -> Vec<Pin> {
    let Ok(text) = std::fs::read_to_string(root.join(crate::PINS_RELATIVE)) else {
        return Vec::new();
    };
    pins_from_text(&text)
}

/// The pin reader split out of the file read, so it can be tested on a fixture.
pub fn pins_from_text(text: &str) -> Vec<Pin> {
    let mut pins = Vec::new();
    let mut current: Option<Pin> = None;
    for line in text.lines() {
        let stripped = strip_toml_comment(line);
        let trimmed = stripped.trim();
        if let Some(name) = trimmed.strip_prefix("[sources.") {
            if let Some(pin) = current.take() {
                pins.push(pin);
            }
            current = Some(Pin {
                name: strip_controls(name.trim_end_matches(']')),
                repo: String::new(),
                test_enabled: false,
                always: false,
                topics: Vec::new(),
            });
            continue;
        }
        let Some(pin) = current.as_mut() else {
            continue;
        };
        if let Some(value) = trimmed.strip_prefix("repo") {
            if let Some(value) = value.trim_start().strip_prefix('=') {
                pin.repo = strip_controls(&unquote(value.trim()));
            }
        } else if let Some(value) = trimmed.strip_prefix("test_enabled") {
            if let Some(value) = value.trim_start().strip_prefix('=') {
                pin.test_enabled = value.trim() == "true";
            }
        } else if let Some(value) = trimmed.strip_prefix("always") {
            if let Some(value) = value.trim_start().strip_prefix('=') {
                pin.always = value.trim() == "true";
            }
        } else if let Some(value) = trimmed.strip_prefix("topics")
            && let Some(value) = value.trim_start().strip_prefix('=')
        {
            pin.topics = unquote(value.trim())
                .split(',')
                .map(|topic| strip_controls(topic.trim()).to_ascii_lowercase())
                .filter(|topic| !topic.is_empty())
                .collect();
        }
    }
    if let Some(pin) = current.take() {
        pins.push(pin);
    }
    pins
}

/// Drop an inline TOML comment without touching a `#` inside a quoted value.
fn strip_toml_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if let Some(active) = quote {
            out.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' && active == '"' {
                escaped = true;
            } else if character == active {
                quote = None;
            }
        } else if character == '"' || character == '\'' {
            quote = Some(character);
            out.push(character);
        } else if character == '#' {
            break;
        } else {
            out.push(character);
        }
    }
    out
}

/// A TOML scalar string or boolean, with its quotes removed.
fn unquote(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('"')
        .trim_end_matches('"')
        .to_owned()
}

/// Comma-separated pin names: the honest "best implementation of everything" list a prompt compares against.
pub fn reference_names(pins: &[Pin]) -> String {
    let names: Vec<&str> = pins.iter().map(|pin| pin.name.as_str()).collect();
    names.join(", ")
}

/// Map from each `docs/function/<page>.md` the superset ledger cites to the pinned sources its row cites alongside it, parsed once from `docs/method-superset.md`. This is the precise row→upstream link: a matrix row's own page names exactly the references its implementation was read against.
fn superset_sources() -> &'static std::collections::HashMap<String, Vec<String>> {
    static MAP: std::sync::OnceLock<std::collections::HashMap<String, Vec<String>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| {
        let text = include_str!("../../../docs/method-superset.md");
        let mut map: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let Some(matrix) = text
            .split("<!-- matrix:begin -->")
            .nth(1)
            .and_then(|rest| rest.split("<!-- matrix:end -->").next())
        else {
            return map;
        };
        for line in matrix.lines() {
            let line = line.trim();
            if !line.starts_with('|') {
                continue;
            }
            let cells = cells(line);
            if cells.len() < 5
                || cells[0].is_empty()
                || cells[0] == "row"
                || cells[0]
                    .chars()
                    .all(|character| character == '-' || character == ':')
            {
                continue;
            }
            let refs = &cells[3];
            let mut sources: Vec<String> = Vec::new();
            let mut pages: Vec<String> = vec![format!("docs/function/{}.md", cells[0])];
            for reference in refs.split(',') {
                let reference = reference.trim();
                if let Some(rest) = reference.strip_prefix("upstream/") {
                    let source = rest.split('/').next().unwrap_or_default();
                    if !source.is_empty() && !sources.contains(&source.to_owned()) {
                        sources.push(source.to_owned());
                    }
                } else if reference.starts_with("docs/function/")
                    && std::path::Path::new(reference)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                    && !pages.iter().any(|page| page.as_str() == reference)
                {
                    pages.push(reference.to_owned());
                }
            }
            for page in pages {
                let entry = map.entry(page).or_default();
                for source in &sources {
                    if !entry.contains(source) {
                        entry.push(source.clone());
                    }
                }
            }
        }
        map
    })
}

/// Whether `name` appears in `text` as a whole token, case-insensitively; hyphens stay inside a name so `sing-box` does not claim `sing-box-extended`.
fn names_pin(text: &str, name: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let needle = name.to_ascii_lowercase();
    let boundary = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
    lower.match_indices(needle.as_str()).any(|(at, _)| {
        let before = at.checked_sub(1).map(|index| lower.as_bytes()[index]);
        let after = lower.as_bytes().get(at + needle.len()).copied();
        before.is_none_or(|byte| !boundary(byte)) && after.is_none_or(|byte| !boundary(byte))
    })
}

/// The pins one row should be compared against: the superset ledger's sources for the row's page, else pins named exactly in the row's `supported today by` cell.
pub fn references_for_row(pins: &[Pin], row: &MethodRow) -> String {
    let mut hits: Vec<String> = Vec::new();
    let mut pages: Vec<&str> = Vec::new();
    if !row.page.is_empty() {
        pages.push(row.page.as_str());
    }
    for token in row
        .text
        .split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '/' | '.' | '-' | '_'))
        })
        .filter(|token| {
            token.starts_with("docs/function/")
                && std::path::Path::new(token)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
    {
        if !pages.contains(&token) {
            pages.push(token);
        }
    }
    for page in &pages {
        if let Some(sources) = superset_sources().get(*page) {
            for source in sources {
                if !hits.contains(source) {
                    hits.push(source.clone());
                }
            }
        }
    }
    if !hits.is_empty() {
        let matched: Vec<&str> = pins
            .iter()
            .filter(|pin| hits.contains(&pin.name))
            .map(|pin| pin.name.as_str())
            .collect();
        if !matched.is_empty() {
            return matched.join(", ");
        }
    }
    let support = cells(&row.text).pop().unwrap_or_default();
    pins.iter()
        .filter(|pin| names_pin(&support, &pin.name))
        .map(|pin| pin.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The pins a rowless template compares against: the `always` set plus pins its text names or topics, else the full pin list.
pub fn references_for(pins: &[Pin], row: &str) -> String {
    let lower = row.to_ascii_lowercase();
    let matched: Vec<&str> = pins
        .iter()
        .filter(|pin| pin.relevant_to(&lower))
        .map(|pin| pin.name.as_str())
        .collect();
    if matched.is_empty() {
        return reference_names(pins);
    }
    matched.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MATRIX: &str = "\
### A — proxy protocols

| # | method | state | notes | supported today by |
| --- | --- | --- | --- | --- |
| 1 | VLESS TCP REALITY | **server only** | [vless](docs/function/vless.md) | notes |
| 3 | VLESS TCP none | implemented | [vless](docs/function/vless.md) | both roles |
| 16 | ed httpUpgrade | parsed, **not carried** | [x](docs/function/carrier-httpupgrade.md) | note |
| 17 | a half-wired row | partial — high priority | [x](docs/function/half.md) | note |

### C — VPN

| # | method | state | notes | supported today by |
| --- | --- | --- | --- | --- |
| 45 | WireGuard (UDP) | planned | Xray-core, sing-box | — |
| 46 | Out of rotation | not-scheduled | configer | — |
| 76 | Foxy lane | in tree, proven | configer | — |
";

    fn find(rows: &[MethodRow], index: &str) -> MethodRow {
        rows.iter()
            .find(|row| row.index == index)
            .cloned()
            .unwrap_or_else(|| panic!("row {index} missing: {rows:?}"))
    }

    #[test]
    fn a_row_without_implemented_in_its_state_cell_is_open() {
        let rows = methods_from_text(MATRIX);
        // `server only` and `not carried` stay open despite prose beside them: the verdict lives in the state cell alone.
        assert!(!find(&rows, "1").implemented);
        assert!(!find(&rows, "16").implemented);
        assert!(!find(&rows, "45").implemented);
        assert_eq!(find(&rows, "1").gap, Gap::Partial);
        assert_eq!(find(&rows, "16").gap, Gap::Partial);
        assert_eq!(find(&rows, "45").gap, Gap::Planned);
        assert_eq!(find(&rows, "46").gap, Gap::NotScheduled);
        assert!(find(&rows, "17").high_priority);
    }

    #[test]
    fn an_implemented_row_is_closed_and_both_roles_counts_as_shipped() {
        let rows = methods_from_text(MATRIX);
        assert!(find(&rows, "3").implemented);
        assert!(find(&rows, "76").implemented);
    }

    #[test]
    fn the_state_cell_is_the_third_column_in_every_table() {
        let rows = methods_from_text(MATRIX);
        assert_eq!(find(&rows, "1").section, 'A');
        assert_eq!(find(&rows, "1").state, "server only");
        assert_eq!(find(&rows, "45").section, 'C');
        assert_eq!(find(&rows, "45").state, "planned");
    }

    #[test]
    fn an_escaped_pipe_stays_in_its_cell_and_still_reads_the_state() {
        let rows = methods_from_text(
            "### C — VPN\n\n| # | method | state | supported today by |\n| --- | --- | --- | --- |\n| 121 | freedom `proxyProtocol: 1\\|2` send | planned — high priority | ref |\n",
        );
        let row = &rows[0];
        assert_eq!(row.method, "freedom proxyProtocol: 1|2 send");
        assert_eq!(row.state, "planned — high priority");
        assert_eq!(row.gap, Gap::Planned);
        assert!(row.high_priority);
    }

    #[test]
    fn method_names_are_cleaned_and_pages_derived() {
        let rows = methods_from_text(MATRIX);
        assert_eq!(find(&rows, "1").method, "VLESS TCP REALITY");
        assert_eq!(find(&rows, "1").page, "docs/function/vless.md");
        assert_eq!(find(&rows, "45").page, "docs/function/wireguard-udp.md");
    }

    #[test]
    fn the_live_matrix_reads_and_has_open_rows() {
        let rows = methods_from_text(include_str!("../../../docs/matrix.md"));
        assert!(!rows.is_empty(), "the matrix should have rows");
        // Some rows done, some not: a reader finding only one class has mis-parsed a column.
        assert!(rows.iter().any(|row| row.implemented));
        assert!(rows.iter().any(|row| !row.implemented));
        for letter in ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J'] {
            assert!(
                rows.iter().any(|row| row.section == letter),
                "section {letter} not read"
            );
        }
    }

    #[test]
    fn row_references_come_from_the_superset_ledger_through_the_method_page() {
        let pins = pins_from_text(include_str!("../../../upstream/pins.toml"));
        let rows = methods_from_text(include_str!("../../../docs/matrix.md"));
        let quic = rows
            .iter()
            .find(|row| row.page == "docs/function/carrier-quic.md")
            .expect("the carrier-quic row");
        let refs = references_for_row(&pins, quic);
        assert!(refs.contains("quiche"), "{refs}");
        assert!(refs.contains("xray-core"), "{refs}");
        // A row whose page the ledger does not carry takes only pins named exactly in its support cell.
        let bare = rows
            .iter()
            .find(|row| !row.real_page)
            .expect("a greenfield row");
        let bare_refs = references_for_row(&pins, bare);
        let support = cells(&bare.text).pop().unwrap_or_default();
        for pin in &pins {
            if !names_pin(&support, &pin.name) {
                assert!(
                    !names_pin(&bare_refs, &pin.name),
                    "{pin:?} rode into {bare_refs}"
                );
            }
        }
    }

    #[test]
    fn the_tun_row_names_its_ledger_sources_without_the_always_set() {
        let pins = pins_from_text(include_str!("../../../upstream/pins.toml"));
        let rows = methods_from_text(include_str!("../../../docs/matrix.md"));
        let tun = rows
            .iter()
            .find(|row| row.method == "TUN inbound (native)")
            .expect("row A98");
        assert_eq!(
            references_for_row(&pins, tun),
            "xray-core, sing-box, xray-rust, zray-core"
        );
    }

    #[test]
    fn a_row_names_only_exact_support_pins_and_empty_stays_empty() {
        let pins = pins_from_text(
            "[sources.xray-core]\nalways = true\n\n[sources.sing-box]\nalways = true\n\n[sources.sing-box-extended]\nalways = true\n\n[sources.mihomo]\ntopics = \"quic\"\n\n[sources.mieru]\ntopics = \"mieru\"\n",
        );
        let row = MethodRow {
            section: 'A',
            index: "999".to_owned(),
            method: "Sudoku protocol".to_owned(),
            state: "planned".to_owned(),
            implemented: false,
            gap: Gap::Planned,
            high_priority: false,
            page: "docs/function/missing.md".to_owned(),
            real_page: false,
            text:
                "| 999 | Sudoku protocol | planned | notes | sing-box-extended (pinned), mihomo |"
                    .to_owned(),
        };
        assert_eq!(references_for_row(&pins, &row), "sing-box-extended, mihomo");
        let empty = MethodRow {
            text: "| 998 | No support | planned | notes | — |".to_owned(),
            index: "998".to_owned(),
            method: "No support".to_owned(),
            ..row
        };
        assert_eq!(references_for_row(&pins, &empty), "");
    }

    #[test]
    fn control_bytes_are_stripped_from_cells_and_pins() {
        assert_eq!(clean_cell("a\u{1b}]52;x\u{7}b"), "a]52;xb");
        let pins = pins_from_text("[sources.ev\u{1b}il]\nrepo = \"https://x.test/\u{1b}[31m\"\n");
        assert_eq!(pins[0].name, "evil");
        assert_eq!(pins[0].repo, "https://x.test/[31m");
    }

    #[test]
    fn pins_are_read_by_name_repo_and_enablement() {
        let pins = pins_from_text(
            "[sources.xray-core]\nrepo = \"https://github.com/X/Y\"\nrev = \"abc\"\ntest_enabled  = false\nalways        = true\n\n[sources.zray-core]\nrepo = \"https://github.com/zeghostwriter/Zray-Core\"\ntest_enabled  = true\n",
        );
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0].name, "xray-core");
        assert!(!pins[0].test_enabled);
        assert!(pins[0].always);
        assert_eq!(pins[1].repo, "https://github.com/zeghostwriter/Zray-Core");
        assert!(pins[1].test_enabled);
        assert_eq!(reference_names(&pins), "xray-core, zray-core");
    }

    #[test]
    fn a_references_list_draws_the_core_set_plus_what_the_row_names() {
        let pins = pins_from_text(
            "[sources.sing-box]\nalways        = true\n\n[sources.quiche]\ntopics        = \"quic, h3, masque\"\n\n[sources.clash-rs]\ntopics        = \"tun2socks\"\n",
        );
        let quic_row = "| 13 | VLESS over QUIC | client only | quiche with ALPN `h3` |";
        assert_eq!(references_for(&pins, quic_row), "sing-box, quiche");
        assert_eq!(
            references_for(&pins, "| 58 | tun2socks engine |"),
            "sing-box, clash-rs"
        );
        // A row that matches nothing falls back to the full list rather than a blank.
        let no_core = pins_from_text(
            "[sources.quiche]\ntopics        = \"quic\"\n\n[sources.clash-rs]\ntopics        = \"tun2socks\"\n",
        );
        assert_eq!(
            references_for(&no_core, "no topic here"),
            "quiche, clash-rs"
        );
        // The no-row fallback is the core set.
        assert_eq!(references_for(&pins, ""), "sing-box");
    }

    #[test]
    fn the_live_pins_resolve() {
        let pins = pins_from_text(include_str!("../../../upstream/pins.toml"));
        assert!(pins.len() >= 13, "expected at least the thirteen pins");
        assert!(pins.iter().any(|pin| pin.name == "xray-core-rust"));
        let mihomo = pins
            .iter()
            .find(|pin| pin.name == "mihomo")
            .expect("the Mihomo kernel is pinned");
        assert!(!mihomo.always);
        assert!(mihomo.relevant_to("| 58 | tun2socks engine |"));
        assert!(!mihomo.relevant_to("| 13 | VLESS over QUIC |"));
        // The always set is the three same-format cores, and nothing else claims it.
        let always: Vec<&str> = pins
            .iter()
            .filter(|pin| pin.always)
            .map(|pin| pin.name.as_str())
            .collect();
        assert_eq!(always, ["xray-core", "sing-box", "xray-core-rust"]);
    }

    #[test]
    fn a_quic_matrix_row_draws_quiche_and_not_the_unrelated_pins() {
        let pins = pins_from_text(include_str!("../../../upstream/pins.toml"));
        let rows = methods_from_text(include_str!("../../../docs/matrix.md"));
        let quic = rows
            .iter()
            .find(|row| row.method == "VLESS over QUIC")
            .expect("the VLESS over QUIC row is in the matrix");
        let refs = references_for(&pins, &quic.text).to_ascii_lowercase();
        assert!(refs.contains("quiche"), "{refs}");
        assert!(refs.contains("xray-core"), "core set always rides: {refs}");
        for unrelated in [
            "clash-rs",
            "mihomo",
            "slipstream",
            "mqvpn",
            "amnezia-client",
        ] {
            assert!(
                !refs.contains(unrelated),
                "{unrelated} rode into a QUIC row: {refs}"
            );
        }
        let tun = rows
            .iter()
            .find(|row| row.method.starts_with("tun2socks"))
            .expect("the tun2socks row is in the matrix");
        let tun_refs = references_for(&pins, &tun.text).to_ascii_lowercase();
        assert!(tun_refs.contains("clash-rs"), "{tun_refs}");
        assert!(tun_refs.contains("mihomo"), "{tun_refs}");
        assert!(
            !tun_refs.contains("quiche"),
            "quiche rode into a tun row: {tun_refs}"
        );
    }

    #[test]
    fn slugs_are_hyphenated_and_never_empty() {
        assert_eq!(slugify_method("WireGuard (UDP)"), "wireguard-udp");
        assert_eq!(slugify_method("VLESS over ws"), "vless-over-ws");
        assert_eq!(slugify_method("!!!"), "method");
    }

    #[test]
    fn is_implemented_follows_the_stated_rule() {
        assert!(is_implemented("implemented"));
        assert!(is_implemented("implemented, both roles"));
        assert!(is_implemented("in tree, every carrier socket-proven"));
        assert!(is_implemented("**both roles, raw + ws**"));
        assert!(!is_implemented("planned"));
        assert!(!is_implemented("refused"));
        assert!(!is_implemented("refused by name"));
        assert!(is_implemented(
            "implemented — low-order X25519 keys refused"
        ));
        assert!(is_implemented("implemented — refused keys are skipped"));
        assert_eq!(
            gap_of("implemented — low-order X25519 keys refused"),
            Gap::Shipped
        );
        assert_eq!(
            gap_of("implemented — refused keys are skipped"),
            Gap::Shipped
        );
        assert_eq!(gap_of("refused by name"), Gap::Planned);
        assert!(!is_implemented("**server only**"));
        assert!(!is_implemented("parsed, **not carried**"));
    }

    #[test]
    fn the_soar_row_reads_as_shipped_and_its_details_do_not_refuse_it() {
        let rows = methods_from_text(include_str!("../../../docs/matrix.md"));
        let row = rows
            .iter()
            .find(|row| row.section == 'E' && row.index == "119")
            .expect("row E119");
        assert!(row.implemented, "{}", row.state);
        assert_eq!(row.gap, Gap::Shipped);
    }

    #[test]
    fn a_partial_cell_is_open_even_when_it_names_both_roles() {
        assert!(!is_implemented(
            "partial — both roles carry the client wire; the server half is next"
        ));
        assert_eq!(
            gap_of("partial — both roles carry the client wire; the server half is next"),
            Gap::Partial
        );
        let rows = methods_from_text(include_str!("../../../docs/matrix.md"));
        for row in rows
            .iter()
            .filter(|row| row.state.to_ascii_lowercase().starts_with("partial"))
        {
            assert!(
                !row.implemented,
                "{} reads as shipped: {}",
                row.key(),
                row.state
            );
            assert_eq!(row.gap, Gap::Partial, "{}: {}", row.key(), row.state);
        }
    }

    #[test]
    fn half_roles_and_negated_verdicts_are_not_shipped() {
        assert!(!is_implemented("implemented, client only"));
        assert!(!is_implemented("implemented, server only"));
        assert!(!is_implemented(
            "implemented — client only: handshake wired"
        ));
        assert_eq!(
            gap_of("implemented — client only: handshake wired"),
            Gap::Partial
        );
        assert!(!is_implemented(
            "implemented — client only - handshake wired"
        ));
        assert_eq!(
            gap_of("implemented — client only - handshake wired"),
            Gap::Partial
        );
        assert!(is_implemented(
            "implemented for both roles; server only logs connection transitions"
        ));
        assert_eq!(
            gap_of("implemented for both roles; server only logs connection transitions"),
            Gap::Shipped
        );
        assert!(!is_implemented("not in tree"));
        assert!(!is_implemented("in tree, not in tree"));
        assert!(is_implemented(
            "implemented for both roles; upstream test driver not in tree"
        ));
        assert_eq!(
            gap_of("implemented for both roles; upstream test driver not in tree"),
            Gap::Shipped
        );
        assert!(!is_implemented("not-scheduled — both roles still missing"));
        assert_eq!(
            gap_of("not-scheduled — both roles still missing"),
            Gap::NotScheduled
        );
        assert_eq!(gap_of("implemented, client only"), Gap::Partial);
        assert_eq!(gap_of("not in tree"), Gap::Planned);
        assert_eq!(gap_of("not fully implemented"), Gap::Planned);
    }

    #[test]
    fn a_level_two_heading_ends_the_matrix_section() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n\n## Examples\n\n| 2 | two | planned |\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key(), "A1");
    }

    #[test]
    fn a_tab_after_a_heading_marker_ends_the_matrix_section() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n\n##\tExamples\n\n| 2 | two | planned |\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key(), "A1");
    }

    #[test]
    fn a_bare_level_two_heading_ends_the_matrix_section() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n\n##\n\n| 2 | two | planned |\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key(), "A1");
    }

    #[test]
    fn an_indented_table_line_is_code_not_a_matrix_row() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n    | 99 | example | planned |\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key(), "A1");
    }

    #[test]
    fn a_heading_inside_a_fence_does_not_end_the_matrix_section() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n\n```text\n## Example\n```\n\n| 2 | two | planned |\n",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].key(), "A2");
    }

    #[test]
    fn an_indented_heading_is_code_not_a_section_end() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n\n    ## Example\n\n| 2 | two | planned |\n",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].key(), "A2");
    }

    #[test]
    fn an_inline_toml_comment_does_not_change_a_pin_field() {
        let pins = pins_from_text(
            "[sources.xray-core] # core reference\nrepo = \"https://example.test/a#b\" # pinned\nalways = true # every row\n",
        );
        assert_eq!(pins[0].repo, "https://example.test/a#b");
        assert!(pins[0].always);
    }

    #[test]
    fn unimplemented_is_planned_and_not_yet_is_not_shipped() {
        assert!(!is_implemented("unimplemented"));
        assert!(!is_implemented("not yet implemented"));
        assert!(!is_implemented("not fully implemented"));
        assert_eq!(gap_of("unimplemented"), Gap::Planned);
    }

    #[test]
    fn a_prose_heading_does_not_open_a_matrix_section() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state |\n| --- | --- | --- |\n| 1 | one | planned |\n\n### Conformance, per row\n\n| 2 | two | planned |\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].section, 'A');
        assert_eq!(rows[0].index, "1");
    }

    #[test]
    fn three_hyphens_in_a_note_do_not_make_the_row_a_separator() {
        let rows = methods_from_text(
            "### A — proxy protocols\n\n| # | method | state | notes |\n| --- | --- | --- | --- |\n| 1 | one | planned | a --- b |\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "planned");
    }

    #[test]
    fn a_gap_says_what_is_missing_and_not_scheduled_stays_out_of_the_draw() {
        assert_eq!(gap_of("implemented"), Gap::Shipped);
        assert_eq!(gap_of("partial — raw carrier only"), Gap::Partial);
        assert_eq!(gap_of("**server only**"), Gap::Partial);
        assert_eq!(gap_of("refused by name"), Gap::Planned);
        assert_eq!(gap_of("planned — high priority"), Gap::Planned);
        assert_eq!(gap_of("not-scheduled"), Gap::NotScheduled);
        assert_eq!(
            gap_of("a verdict this reader has not seen"),
            Gap::Unclassified
        );
        assert!(!Gap::NotScheduled.is_drawable());
        assert!(Gap::Unclassified.is_drawable());
        assert!(Gap::Partial.is_drawable());
        assert!(Gap::Partial.rank() < Gap::Planned.rank());
        assert!(Gap::Planned.rank() < Gap::Unclassified.rank());
    }
}
