module mitmproxy

go 1.22.2

replace golang.org/x/net => github.com/golang/net v0.35.0

replace golang.org/x/text => github.com/golang/text v0.22.0

require github.com/corazawaf/coraza/v3 v3.2.1

require (
	github.com/corazawaf/libinjection-go v0.2.1 // indirect
	github.com/elazarl/goproxy v1.7.2 // indirect
	github.com/magefile/mage v1.15.0 // indirect
	github.com/petar-dambovaliev/aho-corasick v0.0.0-20240411101913-e07a1f0e8eb4 // indirect
	github.com/tidwall/gjson v1.17.1 // indirect
	github.com/tidwall/match v1.1.1 // indirect
	github.com/tidwall/pretty v1.2.1 // indirect
	golang.org/x/net v0.35.0 // indirect
	golang.org/x/sync v0.11.0 // indirect
	golang.org/x/text v0.22.0 // indirect
	rsc.io/binaryregexp v0.2.0 // indirect
)

replace rsc.io/binaryregexp => github.com/rsc/binaryregexp v0.2.0

replace google.golang.org/protobuf => github.com/protocolbuffers/protobuf-go v1.31.0

replace golang.org/x/sync => github.com/golang/sync v0.10.0

replace golang.org/x/sys => github.com/golang/sys v0.29.0
