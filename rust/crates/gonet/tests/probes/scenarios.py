"""Scenarios for netgo_probe.py: resolver files, environment and scripted DNS servers.

Each scenario: name, probes ([op, args...]), resolv/hosts/nss file texts, dns (fakedns.py
script per server address), env, hostname, absent (replace /etc by a directory holding only
the given files; `etc` adds files, a value None leaves a file out, {"dir": True} makes it a
directory), nscd (a /run/nscd/socket exists), deviation (D6: a GODEBUG setting Go acts on and
the port ignores; only stdout is compared, the stderr difference is reported).

The first part is the pure-Go resolver matrix the crate was first proved with; the second
holds everything the cgo build (no `netgo` tag) used to leave to glibc, and GODEBUG.
"""
import json

NS2 = 'nameserver 127.0.0.2\n'
NX = {'rcode': 3}
def dns(default, rules=None, ip='127.0.0.2'):
    return {ip: {'default': default, 'rules': rules or {}}}
S = []
def add(name, probes, **kw):
    S.append(dict(name=name, probes=probes, **kw))
P = lambda *a: list(a)
std = [P('dial', 'tcp', 'db:5432'), P('lookupip', 'db'), P('dial', 'tcp', 'db.example.com:5432'), P('dial', 'tcp4', 'db:5432'), P('dial', 'tcp6', 'db:5432')]
add('nxdomain', std, resolv=NS2, dns=dns(NX))
add('machine-like', std, resolv='nameserver 127.0.0.2\nnameserver 127.0.0.3\noptions timeout:2 attempts:3\n', dns={**dns(NX), **dns(NX, ip='127.0.0.3')})
add('servfail', std, resolv=NS2 + 'options timeout:1 attempts:1\n', dns=dns({'rcode': 2}))
add('servfail-then-nx', std, resolv='nameserver 127.0.0.2\nnameserver 127.0.0.3\n', dns={**dns({'rcode': 2}), **dns(NX, ip='127.0.0.3')})
add('refused', std, resolv=NS2, dns=dns({'rcode': 5}))
add('notimp', std, resolv=NS2, dns=dns({'rcode': 4}))
add('lame', std, resolv=NS2, dns=dns({'rcode': 0, 'ra': False}))
add('lame-but-aa', std, resolv=NS2, dns=dns({'rcode': 0, 'ra': False, 'aa': True}))
add('lame-with-additional', std, resolv=NS2, dns=dns({'rcode': 0, 'ra': False, 'add_additional': True}))
add('nodata', std, resolv=NS2, dns=dns({'rcode': 0}))
add('a-ok', [P('dial', 'tcp', 'db:47001'), P('dial', 'tcp', 'db:47999'), P('lookupip', 'db'), P('dial', 'tcp6', 'db:47001')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|A': {'answers': [['A', '127.0.0.1']]}}))
add('aaaa-only', [P('dial', 'tcp', 'db:47001'), P('lookupip', 'db'), P('dial', 'tcp4', 'db:47001')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|AAAA': {'answers': [['AAAA', '2001:db8::1']]}}))
add('dual', [P('dial', 'tcp', 'db:47001'), P('dial', 'tcp', 'db:47999'), P('lookupip', 'db')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|A': {'answers': [['A', '127.0.0.1']]}, 'db.|AAAA': {'answers': [['AAAA', '2001:db8::1'], ['AAAA', '::1']]}}))
add('multi-a', [P('dial', 'tcp', 'db:47999'), P('dial', 'tcp', 'db:47001'), P('lookupip', 'db'), P('dial', 'tcp', 'db:47999', '3000')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|A': {'answers': [['A', '127.0.0.3'], ['A', '127.0.0.1'], ['A', '10.1.2.3'], ['A', '169.254.1.1']]}}))
add('mapped-aaaa', [P('dial', 'tcp', 'db:47999'), P('lookupip', 'db')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|AAAA': {'answers': [['AAAA', '::ffff:127.0.0.1']]}}))
add('cname', [P('dial', 'tcp', 'db:47001'), P('lookupip', 'db')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|A': {'answers': [['CNAME', 'real.example.'], ['A', '127.0.0.1']]}, 'db.|AAAA': {'answers': [['CNAME', 'real.example.']]}}))
add('txt-then-a', [P('lookupip', 'db')], resolv=NS2,
    dns=dns({'rcode': 0}, {'db.|A': {'answers': [['TXT', 'hi'], ['A', '127.0.0.1']]}}))
add('search', [P('dial', 'tcp', 'db:47001'), P('dial', 'tcp', 'db2:5432'), P('lookupip', 'db.corp'), P('lookupip', 'a.b.c.d')],
    resolv='nameserver 127.0.0.2\nsearch example.com corp.internal .\n',
    dns=dns(NX, {'db.corp.internal.|A': {'answers': [['A', '127.0.0.1']]}, 'db.corp.internal.|AAAA': {'rcode': 0}, 'db2.example.com.|A': {'rcode': 2}, 'db2.example.com.|AAAA': {'rcode': 2}}))
add('search-ndots', [P('lookupip', 'db'), P('lookupip', 'db.x'), P('lookupip', 'a.b.c')], resolv='nameserver 127.0.0.2\nsearch example.com\noptions ndots:2\n',
    dns=dns(NX, {'db.x.|A': {'rcode': 2}, 'db.x.|AAAA': {'rcode': 2}, 'db.example.com.|A': {'rcode': 5}, 'db.example.com.|AAAA': {'rcode': 5}}))
add('search-ndots0', [P('lookupip', 'db')], resolv='nameserver 127.0.0.2\nsearch example.com\noptions ndots:0\n',
    dns=dns(NX, {'db.|A': {'rcode': 2}, 'db.|AAAA': {'rcode': 2}}))
add('domain', [P('lookupip', 'db')], resolv='nameserver 127.0.0.2\ndomain example.org\n', dns=dns(NX))
add('timeout', [P('dial', 'tcp', 'db:5432'), P('lookupip', 'db')], resolv=NS2 + 'options timeout:1 attempts:1\n', dns=dns({'drop': True}))
add('timeout-then-nx', [P('dial', 'tcp', 'db:5432')], resolv='nameserver 127.0.0.2\nnameserver 127.0.0.3\noptions timeout:1 attempts:1\n', dns={**dns({'drop': True}), **dns(NX, ip='127.0.0.3')})
add('no-server', [P('dial', 'tcp', 'db:5432'), P('lookupip', 'db')], resolv='nameserver 127.0.0.9\n')
add('v6-server', [P('dial', 'tcp', 'db:5432')], resolv='nameserver ::1\n')
add('v6-server-zone', [P('dial', 'tcp', 'db:5432')], resolv='nameserver fe80::1%lo\n')
add('tc-tcp', [P('dial', 'tcp', 'db:47001'), P('lookupip', 'db')], resolv=NS2,
    dns=dns({'rcode': 0, 'tc_udp': True}, {'db.|A': {'tc_udp': True, 'answers': [['A', '127.0.0.1']]}}))
add('tc-tcp-close', [P('dial', 'tcp', 'db:5432')], resolv=NS2, dns=dns({'tc_udp': True, 'tcp_close': True}))
add('tc-tcp-garbage', [P('dial', 'tcp', 'db:5432')], resolv=NS2, dns=dns({'tc_udp': True, 'tcp_garbage': True}))
add('use-vc', [P('dial', 'tcp', 'db:47001'), P('dial', 'tcp', 'nx:1')], resolv=NS2 + 'options use-vc\n',
    dns=dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1']]}, 'db.|AAAA': {'rcode': 0}}))
add('use-vc-noserver', [P('dial', 'tcp', 'db:1')], resolv='nameserver 127.0.0.9\noptions use-vc attempts:1\n')
add('garbage', [P('dial', 'tcp', 'db:5432')], resolv=NS2 + 'options timeout:1 attempts:1\n', dns=dns({'garbage': True}))
add('wrong-id-first', [P('dial', 'tcp', 'db:5432')], resolv=NS2, dns=dns({'rcode': 3, 'wrong_id_first': True}))
add('qd2', [P('dial', 'tcp', 'db:5432')], resolv=NS2, dns=dns({'rcode': 3, 'qd2': True}))
add('badlen', [P('lookupip', 'db')], resolv=NS2, dns=dns({'rcode': 0}, {'db.|A': {'badlen': True, 'answers': [['A', '127.0.0.1'], ['A', '127.0.0.2']]}}))
add('opt-rcode', [P('dial', 'tcp', 'db:5432')], resolv=NS2, dns=dns({'rcode': 0, 'opt_rcode': 1}))
add('opt-rcode-nx', [P('dial', 'tcp', 'db:5432')], resolv=NS2, dns=dns({'rcode': 3, 'opt_rcode': 0}))
add('single-request', std, resolv=NS2 + 'options single-request\n', dns=dns(NX, {'db.|A': {'rcode': 2}}))
add('trust-ad-edns', std, resolv=NS2 + 'options trust-ad edns0 no-reload\n', dns=dns(NX))
add('rotate-1', std, resolv=NS2 + 'options rotate\n', dns=dns(NX))
add('rotate-2', [P('dial', 'tcp', 'db:5432')], resolv='nameserver 127.0.0.2\nnameserver 127.0.0.3\noptions rotate\n', dns={**dns(NX), **dns(NX, ip='127.0.0.3')},
    # Go races its A and AAAA goroutines for the first server: either server is one of Go's outcomes.
    either=[['127.0.0.2:53', '127.0.0.3:53']])
add('unknown-option', [P('dial', 'tcp', 'db:5432')], resolv=NS2 + 'options inet6\n', dns=dns(NX))
add('unknown-keyword', [P('dial', 'tcp', 'db:5432')], resolv=NS2 + 'sortlist 10.0.0.0\n', dns=dns(NX))
add('comments', [P('dial', 'tcp', 'db:5432')], resolv='# c\n; c\nnameserver 127.0.0.2 # x\nnameserver bogus\nnameserver 127.0.0.3\nnameserver 127.0.0.4\nnameserver 127.0.0.5\n', dns=dns(NX))
add('hosts', [P('dial', 'tcp', 'dbhost:47001'), P('dial', 'tcp', 'DBHOST:47999'), P('lookupip', 'dbhost'), P('lookupip', 'alias.example.com'), P('lookupip', 'alias.example.com.'),
              P('dial', 'tcp', 'v6host:5'), P('lookupip', 'v6host'), P('dial', 'tcp', 'both:47999'), P('lookupip', 'both'), P('dial', 'tcp', 'zoned:5'), P('dial', 'tcp', 'localhost:47999')],
    resolv=NS2, dns=dns(NX), hosts='127.0.0.1 localhost\n127.0.0.1 dbhost alias.example.com # c\n::1 v6host\n2001:db8::5 both\n127.0.0.1 both\n10.0.0.1 both\nfe80::1%lo zoned\n0127.0.0.1 bad\n')
add('nss-dns-files', [P('dial', 'tcp', 'dbhost:47001'), P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: dns files\n', hosts='127.0.0.1 dbhost\n')
add('nss-files', [P('dial', 'tcp', 'dbhost:47001'), P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: files\n', hosts='127.0.0.1 dbhost\n')
add('nss-dns', [P('dial', 'tcp', 'dbhost:47001')], resolv=NS2, dns=dns(NX), nss='hosts: dns\n', hosts='127.0.0.1 dbhost\n')
add('nss-mdns', [P('dial', 'tcp', 'dbhost:47001'), P('dial', 'tcp', 'x.local:1'), P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: files mdns4_minimal [NOTFOUND=return] dns\n', hosts='127.0.0.1 dbhost\n')
add('nss-myhostname', [P('dial', 'tcp', 'nope:1'), P('dial', 'tcp', 'localhost:47001')], resolv=NS2, dns=dns(NX), nss='hosts: files myhostname dns\n', hostname='box')
add('nss-resolve', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: files resolve [!UNAVAIL=return] dns\n')
add('nss-criteria', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: files [SUCCESS=return] dns [NOTFOUND=return]\n')
add('nss-nohosts', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='passwd: files\n')
add('nss-garbage', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts files dns\n')
add('godebug-go', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: files resolve dns\n', env={'GODEBUG': 'netdns=go'})
add('godebug-go-nodns', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), nss='hosts: files resolve\n', env={'GODEBUG': 'netdns=cgo,netdns=go'})
add('godebug-cgo', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), env={'GODEBUG': 'netdns=cgo'})
add('godebug-edns0', std, resolv=NS2, dns=dns(NX), env={'GODEBUG': 'netedns0=0'})
add('localdomain', [P('dial', 'tcp', 'nope:1')], resolv=NS2, dns=dns(NX), env={'LOCALDOMAIN': ''})
add('absent-resolv', [P('dial', 'tcp', 'db:5432'), P('lookupip', 'db')], absent=True, hostname='vm.example.org')
add('absent-nss', [P('dial', 'tcp', 'db:5432')], absent=True, resolv=NS2, dns=dns(NX), nss=None)
add('empty-resolv-hostname', [P('lookupip', 'db')], resolv='', hostname='vm.example.org', dns=dns(NX, ip='127.0.0.1'))
add('names', [P('dial', 'tcp', 'a..b:1'), P('dial', 'tcp', '-x:1'), P('dial', 'tcp', 'x-:1'), P('dial', 'tcp', '123:1'), P('dial', 'tcp', 'x.onion:1'), P('dial', 'tcp', 'x.onion.:1'),
              P('dial', 'tcp', ('a' * 63 + '.') * 3 + 'b' * 61 + ':1'), P('dial', 'tcp', ('a' * 63 + '.') * 4 + ':1'), P('dial', 'tcp', 'a' * 64 + ':1'), P('dial', 'tcp', 'db.:1'), P('dial', 'tcp', 'under_score:1')],
    resolv=NS2, dns=dns(NX))
add('addr-forms', [P('dial', 'tcp', '127.0.0.1:47001'), P('dial', 'tcp', '[127.0.0.1]:47001'), P('dial', 'tcp', '[::ffff:127.0.0.1]:47001'), P('dial', 'tcp', '127.0.0.1:+47001'),
                   P('dial', 'tcp', '127.0.0.1:-1'), P('dial', 'tcp', '127.0.0.1:65536'), P('dial', 'tcp', '127.0.0.1:'), P('dial', 'tcp', '[::]:47999'), P('dial', 'tcp', '0.0.0.0:47999'),
                   P('dial', 'tcp', '[fe80::1%lo]:1'), P('dial', 'tcp', '1.2.3.4.5:1'), P('dial', 'tcp', '[::1:1'), P('dial', 'tcp', '::1]:1'), P('dial', 'tcp', 'a]:1'), P('dial', 'tcp', ''),
                   P('dial', 'tcp', '[::1]x:1'), P('dial', 'tcp', '[::1]:1:2'), P('dial', 'tcp', '127.0.0.01:1')], resolv=NS2, dns=dns(NX))
add('deadline', [P('dial', 'tcp', 'db:5432', '800')], resolv=NS2 + 'options timeout:5\n', dns=dns({'drop': True}))
add('deadline-connect', [P('dial', 'tcp', '127.0.0.1:47999', '800'), P('dial', 'tcp', 'db:47001', '800')], resolv=NS2,
    dns=dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1']]}}))

# --- What a cgo build without `netgo` left to glibc: Go's own resolver in the releases. ---
std2 = [P('dial', 'tcp', 'db:5432'), P('lookupip', 'db'), P('dial', 'tcp', 'db.example.com:5432')]
ok_db = dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1']]}, 'db.|AAAA': {'rcode': 0},
                 'db.example.com.|A': {'answers': [['A', '127.0.0.1']]}, 'db.example.com.|AAAA': {'rcode': 0}})
# Environment variables glibc reads (Go's cgo build prefers libc when they are set).
for i, (k, v) in enumerate([('LOCALDOMAIN', ''), ('LOCALDOMAIN', 'example.com'), ('LOCALDOMAIN', 'a.example b.example'),
                            ('RES_OPTIONS', 'ndots:3'), ('RES_OPTIONS', 'timeout:1 attempts:1'), ('RES_OPTIONS', 'rotate'),
                            ('RES_OPTIONS', 'inet6 debug'), ('RES_OPTIONS', 'no-aaaa'), ('HOSTALIASES', '{d}/aliases')]):
    add(f'env-{k.lower()}-{i}', std2 + [P('dial', 'tcp', 'al:47001')], resolv=NS2, dns=ok_db, env={k: v},
        extra={'aliases': 'al db.example.com\n'})
add('env-all-three', std2, resolv=NS2 + 'search corp.example\n', dns=ok_db,
    env={'LOCALDOMAIN': 'example.com', 'RES_OPTIONS': 'ndots:2', 'HOSTALIASES': '{d}/aliases'}, extra={'aliases': 'db x\n'})
add('env-resolv-host-conf', std2, resolv=NS2, dns=ok_db, env={'RESOLV_HOST_CONF': '/nonexistent', 'RESOLV_MULTI': 'off'})
# resolv.conf options Go does not know (the cgo build sent every lookup to libc).
for o in ['inet6', 'no-aaaa', 'trust-ad', 'edns0', 'single-request-reopen', 'no-tld-query', 'ip6-bytestring',
          'ip6-dotint', 'debug', 'insecure1', 'no-check-names', 'no-reload', 'use-vc', 'rotate', 'bogus', 'timeout:x']:
    add(f'opt-{o}', std2 + [P('lookupip', 'db.')], resolv=NS2 + f'options {o}\n', dns=ok_db)
add('opt-sortlist', [P('lookupip', 'db'), P('dial', 'tcp', 'db:47999')], resolv=NS2 + 'sortlist 10.0.0.0/255.0.0.0\n',
    dns=dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1'], ['A', '10.1.2.3']]}, 'db.|AAAA': {'rcode': 0}}))
# nsswitch sources other than files and dns, and non-standard criteria.
nx_hosts = '127.0.0.1 localhost\n127.0.0.1 dbhost\n'
for nss in ['hosts: files resolve [!UNAVAIL=return] dns\n', 'hosts: files mymachines resolve [!UNAVAIL=return] dns myhostname\n',
            'hosts: files sss dns\n', 'hosts: files winbind\n', 'hosts: ldap files\n', 'hosts: nis [NOTFOUND=return] files\n',
            'hosts: resolve\n', 'hosts: files myhostname\n', 'hosts: myhostname dns\n',
            'hosts: files mdns4_minimal [NOTFOUND=return] dns mdns4\n', 'hosts: files mdns6_minimal dns\n', 'hosts: mdns files dns\n',
            'hosts: files [NOTFOUND=continue] dns\n', 'hosts: files dns [!UNAVAIL=return]\n', 'hosts: files [success=return] dns\n',
            'hosts: files [SUCCESS=continue] dns\n', 'hosts: dns [NOTFOUND=return] files\n', 'hosts: files [!foo=bar] dns\n',
            'hosts:\n', 'hosts: files dns\nhosts: dns\n', 'hosts: files\tdns   # c\n', 'hosts files dns\n']:
    add('nss-' + nss.strip().replace(' ', '_')[:40], [P('dial', 'tcp', 'dbhost:47001'), P('dial', 'tcp', 'nope:1'), P('lookupip', 'x.local'),
                                                     P('lookupip', 'localhost'), P('lookupip', 'box'), P('lookupip', '_gateway'),
                                                     P('lookupip', '_outbound'), P('dial', 'tcp', 'localhost.localdomain:47001')],
        resolv=NS2, dns=dns(NX), nss=nss, hosts=nx_hosts, hostname='box')
add('mdns-allow', [P('lookupip', 'x.local'), P('dial', 'tcp', 'nope:1')], absent=True, resolv=NS2, dns=dns(NX),
    nss='hosts: files mdns4_minimal [NOTFOUND=return] dns\n', etc={'mdns.allow': '.local.\n.example.\n'})
# Names Go's cgo build gave to libc, and inet_aton forms glibc accepts.
add('names-cgo', [P('dial', 'tcp', 'a%b:1'), P('dial', 'tcp', 'a\\b:1'), P('lookupip', 'a%lo'), P('lookupip', '127.1'),
                  P('lookupip', '0x7f000001'), P('lookupip', '1.2.3.04'), P('lookupip', '017700000001'), P('dial', 'tcp', '127.1:47001'),
                  P('dial', 'tcp6', '127.1:1'), P('dial', 'tcp4', '[fe80::1%]:1'), P('lookupip', '1.2.3'), P('lookupip', '::ffff:1.2.3.4')],
    resolv=NS2, dns=dns(NX))
# host.conf and gai.conf are glibc's: Go sorts with its own RFC 6724 tables.
add('gai-conf', [P('lookupip', 'db'), P('dial', 'tcp', 'db:47001')], absent=True, resolv=NS2,
    dns=dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1'], ['A', '10.1.2.3']]}, 'db.|AAAA': {'answers': [['AAAA', '::1'], ['AAAA', '2001:db8::1']]}}),
    etc={'gai.conf': 'precedence ::ffff:0:0/96 100\nlabel 2001:db8::/32 9\n', 'host.conf': 'multi off\ntrim .example\nreorder on\n'})
add('gai-conf-nobits', [P('lookupip', 'db')], absent=True, resolv=NS2,
    dns=dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1']]}, 'db.|AAAA': {'answers': [['AAAA', '::1']]}}), etc={'gai.conf': 'precedence ::1 100\n'})
add('host-conf-trim', [P('lookupip', 'db.example'), P('lookupip', 'dbhost')], absent=True, resolv=NS2, dns=dns(NX),
    hosts='127.0.0.1 localhost\n127.0.0.1 dbhost.example\n', etc={'host.conf': 'trim .example\nspoof warn\nnospoof on\n'})
# Named ports: Go's table and /etc/services (the cgo build asked libc first).
add('ports', [P('dial', 'tcp', '127.0.0.1:postgresql'), P('dial', 'tcp', '127.0.0.1:mydb'), P('dial', 'tcp', '127.0.0.1:MYDB'),
              P('dial', 'tcp', '127.0.0.1:hexport'), P('dial', 'tcp', '127.0.0.1:nope'), P('dial', 'tcp4', '127.0.0.1:http'),
              P('dial', 'tcp', '127.0.0.1:udponly'), P('dial', 'tcp', '127.0.0.1:alias47')], absent=True, resolv=NS2, dns=dns(NX),
    etc={'services': 'postgresql 47999/tcp\nmydb 47001/tcp\nhexport 0x10/tcp\nudponly 47001/udp\nother 47001/tcp alias47\n'})
add('ports-no-services', [P('dial', 'tcp', '127.0.0.1:postgresql'), P('dial', 'tcp', '127.0.0.1:https')], absent=True, resolv=NS2, dns=dns(NX))
# Configuration files that are directories, or missing.
for f in ['resolv.conf', 'nsswitch.conf', 'hosts', 'services', 'host.conf', 'gai.conf']:
    kw = dict(resolv=NS2, nss='hosts: files dns\n', hosts='127.0.0.1 localhost\n')
    kw.update({'resolv.conf': {'resolv': None}, 'nsswitch.conf': {'nss': None}, 'hosts': {'hosts': None}}.get(f, {}))
    add(f'dir-{f}', [P('dial', 'tcp', 'db:47001'), P('dial', 'tcp', 'localhost:47001'), P('dial', 'tcp', '127.0.0.1:postgresql')],
        absent=True, dns=ok_db, etc={f: {'dir': True}}, **kw)
# A running nscd (glibc would ask it first): Go's resolver never does.
add('nscd', std2, resolv=NS2, dns=ok_db, nscd=True)
# GODEBUG (D6): ignored. netdns=go|cgo and netedns0=0 print the same as unset; a debug level makes Go
# print resolver debug lines to stderr, which the port does not (approved deviation).
for g in ['netdns=cgo', 'netdns=go', 'netdns=cgo,netdns=go', 'netdns=go,netdns=cgo', 'netedns0=0', 'netdns=', 'netdns=bogus']:
    add('godebug-' + g, std2, resolv=NS2, dns=ok_db, env={'GODEBUG': g}, nss='hosts: files resolve dns\n')
for g in ['netdns=1', 'netdns=2', 'netdns=go+1', 'netdns=cgo+2']:
    add('godebug-' + g, std2, resolv=NS2, dns=ok_db, env={'GODEBUG': g}, deviation='GODEBUG netdns debug output (D6)')


# --- Verifier additions (2026-12-11): netgo edge cases not covered above. ---
adv_probes = [P('dial', 'tcp', 'db:47001'), P('lookupip', 'db'), P('lookupip', 'a.b'), P('dial', 'tcp', 'localhost:47001'),
              P('lookupip', 'foo.localhost'), P('lookupip', 'LocalHost.'), P('dial', 'tcp', 'nope:1')]
adv_dns = dns(NX, {'db.|A': {'answers': [['A', '127.0.0.1']]}, 'db.|AAAA': {'rcode': 0}})
for i, rc in enumerate(['nameserver 127.0.0.2\noptions ndots:16 timeout:0 attempts:0\n',
                        'nameserver 127.0.0.2\noptions ndots:-1 timeout:31 attempts:9\n',
                        'nameserver 127.0.0.2\r\nsearch example.com\r\n',
                        'NAMESERVER 127.0.0.2\nnameserver 127.0.0.2\n',
                        'nameserver 127.0.0.2:53\nnameserver 127.0.0.2\n',
                        'nameserver [127.0.0.2]\nnameserver 127.0.0.2\n',
                        'nameserver 127.0.0.2\nsearch a.example b.example c.example d.example e.example f.example g.example\n',
                        'nameserver 127.0.0.2\nsearch a.example\ndomain b.example\n',
                        'nameserver 127.0.0.2\ndomain b.example\nsearch a.example\n',
                        'nameserver 127.0.0.2   \t\noptions\tndots:1\n',
                        'nameserver 127.0.0.2\nsearch\n',
                        'options ndots:1\n']):
    add(f'adv-resolv-{i}', adv_probes, resolv=rc, dns=adv_dns, env={'LOCALDOMAIN': 'x.example', 'RES_OPTIONS': 'ndots:9'})
for i, nss in enumerate(['HOSTS: dns\n', 'hosts: files dns\r\n', 'hosts:files dns\n', 'hosts: FILES DNS\n', 'hosts: files dns files\n',
                         'hosts: myhostname\n', 'hosts: resolve dns\n', 'hosts: dns resolve files\n', '  hosts: dns\n']):
    add(f'adv-nss-{i}', adv_probes, resolv=NS2, dns=adv_dns, nss=nss, hosts='127.0.0.1 localhost dbx\n', hostname='box')
add('adv-hosts-nolocalhost', adv_probes, resolv=NS2, dns=adv_dns, hosts='# empty\n')
add('adv-hosts-crlf', adv_probes + [P('lookupip', 'dbx'), P('lookupip', 'DBX.')], resolv=NS2, dns=adv_dns,
    hosts='127.0.0.1 localhost\r\n127.0.0.1 dbx\r\n::1 localhost\r\n')
add('adv-hosts-mapped', [P('lookupip', 'm4'), P('dial', 'tcp', 'm4:47001'), P('dial', 'tcp6', 'm4:47001')], resolv=NS2, dns=adv_dns,
    hosts='127.0.0.1 localhost\n::ffff:127.0.0.1 m4\n')
add('adv-hostaliases-only', [P('dial', 'tcp', 'al:47001'), P('lookupip', 'al')], resolv=NS2, dns=adv_dns,
    env={'HOSTALIASES': '{d}/aliases'}, extra={'aliases': 'al db\n'})
add('adv-services-proto-case', [P('dial', 'tcp', '127.0.0.1:mydb'), P('dial', 'tcp', '127.0.0.1:MyDb'), P('dial', 'tcp', '127.0.0.1:a b'),
                                P('dial', 'tcp', '127.0.0.1:0'), P('dial', 'tcp', '127.0.0.1:big')], absent=True, resolv=NS2, dns=dns(NX),
    etc={'services': 'mydb\t47001/TCP\nMyDb 47999/tcp\nbig 70000/tcp\n# c\n'})


if __name__ == '__main__':
    print(json.dumps(S, indent=1))
