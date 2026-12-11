"""ADR-019 (client identification) for the Snowflake front-door harnesses: the port's login
`CLIENT_ENVIRONMENT` leaves out gosnowflake's `omitempty` descriptive fields (`OS_DETAILS`,
`ISA`, `CORE_*`, `CGO_ENABLED`, `LINKING_MODE`, `LIBC_*`) and sends `APPLICATION_PATH` and
`OS_VERSION` as `unknown` instead of the executable's path and the kernel release. `go_body`
applies exactly that to a request body recorded from Go `./tbls` (only Go's: the port's
bodies are compared as sent); the same rule as tests/replay.rs `adr019_go_body`."""
import re

DROPPED = [re.compile(p) for p in (
    r',"OS_DETAILS":\{[^}]*\}',
    r',"ISA":"[^"]*"',
    r',"CORE_VERSION":"(\\.|[^"\\])*"',
    r',"CORE_LOAD_ERROR":"(\\.|[^"\\])*"',
    r',"CORE_FILE_NAME":"(\\.|[^"\\])*"',
    r',"CGO_ENABLED":(true|false)',
    r',"LINKING_MODE":"[^"]*"',
    r',"LIBC_FAMILY":"[^"]*"',
    r',"LIBC_VERSION":"[^"]*"',
)]
APP_PATH = re.compile(r'"APPLICATION_PATH":"(\\.|[^"\\])+"')
OS_VERSION = re.compile(r'"OS_VERSION":"(\\.|[^"\\])*"')


def go_body(body):
    for r in DROPPED:
        body = r.sub('', body)
    body = APP_PATH.sub('"APPLICATION_PATH":"unknown"', body)
    return OS_VERSION.sub('"OS_VERSION":"unknown"', body)


if __name__ == '__main__':
    go = ('{"CLIENT_ENVIRONMENT":{"APPLICATION":"tbls","APPLICATION_PATH":"/home/u/tbls","OS":"linux",'
          '"OS_VERSION":"Linux-6","OS_DETAILS":{"ID":"debian"},"ISA":"amd64","OCSP_MODE":"FAIL_OPEN",'
          '"GO_VERSION":"go1.27.3","PLATFORM":["disabled"],"CORE_LOAD_ERROR":"x","CGO_ENABLED":true,'
          '"LINKING_MODE":"dynamic","LIBC_FAMILY":"glibc","LIBC_VERSION":"2.36"}}')
    want = ('{"CLIENT_ENVIRONMENT":{"APPLICATION":"tbls","APPLICATION_PATH":"unknown","OS":"linux",'
            '"OS_VERSION":"unknown","OCSP_MODE":"FAIL_OPEN","GO_VERSION":"go1.27.3","PLATFORM":["disabled"]}}')
    assert go_body(go) == want, go_body(go)
    assert go_body('{"APPLICATION_PATH":""}') == '{"APPLICATION_PATH":""}'
    print('ok')
