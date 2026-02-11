# ant-path-matcher

Ant-style path matcher for Go, compatible with Casbin.

## Features
- `?` matches one character
- `*` matches zero or more characters
- `**` matches zero or more directories
- `{var:regex}` matches a regex and captures a variable

## Install
```bash
go get ant-path-matcher
```

## Usage
```go
import "ant-path-matcher"

ok := antpathmatcher.Match("/foo/*", "/foo/bar")
```

### Casbin
```go
e.AddFunction("antMatch", antpathmatcher.MatchFunc)
```

## Tests
```bash
go test ./...
```
