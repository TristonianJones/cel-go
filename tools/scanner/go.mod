module cel.dev/cel-go/tools/scanner

go 1.26.10

require (
	cel.dev/cel-go v0.26.1
	cel.dev/cel-go/ext/a2a v0.0.0-00010101000000-000000000000
	cel.dev/cel-go/ext/classify v0.0.0-00010101000000-000000000000
	cel.dev/cel-go/ext/mcp v0.0.0-00010101000000-000000000000
	cel.dev/cel-go/policy v0.0.0-20250311174852-f5ea07b389a1
	go.yaml.in/yaml/v3 v3.0.4
)

require (
	cel.dev/expr v0.25.1 // indirect
	github.com/antlr4-go/antlr/v4 v4.13.1 // indirect
	golang.org/x/exp v0.0.0-20240823005443-9b4947da3948 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20250311190419-81fb87f6b8bf // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20250311190419-81fb87f6b8bf // indirect
	google.golang.org/protobuf v1.36.10 // indirect
)

replace cel.dev/cel-go => ../..

replace cel.dev/cel-go/ext/a2a => ../../ext/a2a

replace cel.dev/cel-go/ext/classify => ../../ext/classify

replace cel.dev/cel-go/ext/mcp => ../../ext/mcp

replace cel.dev/cel-go/policy => ../../policy
