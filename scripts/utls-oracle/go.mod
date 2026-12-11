module utlsoracle

// The oracle builds each preset with the uTLS revision xray-core requires, so the
// golden is the bytes that reference actually puts on the wire. `go mod tidy`
// resolves from the module cache offline once xray-core's own go.mod has been
// fetched; the checksum file below pins every transitive module.
go 1.27

require github.com/refraction-networking/utls v1.8.3-0.20261108164504-a13c59ffe98b

require (
	github.com/klauspost/compress v1.20.1 // indirect
	github.com/molecule-man/go-brrr v1.2.0 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)
