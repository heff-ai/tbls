#!/usr/bin/env python3
"""Go `./tbls` vs the Rust front door (`rust/app/target/debug/tbls`): one command matrix per
data source, each implementation in its own work directory with the same relative paths.

Library used by the front-door harnesses of the cloud drivers
(`drivers-spanner-rs/tests/fixtures/frontdoor/run.py`, `drivers-bq-rs/tests/probes/frontdoor.py`).

Per step it compares stdout, stderr and the exit code (after `norm`), and every file the step
writes: byte for byte, except ER images (ADR-013: they must exist on both sides with the same
names and decode: SVG parses as XML with an <svg> root, PNG/JPG decode with Pillow) and xlsx
workbooks (ADR-015: zip record fields except compressed sizes/offsets, and every part's
uncompressed bytes after renumbering Go's random relationship ids).

A Rust step that fell back to the original (`RUST_ANYTHING_FALLBACK_LOG` written) counts as
declined, not identical.
"""
import io, json, os, re, shutil, subprocess, tempfile, time, zipfile
import xml.etree.ElementTree as ET

REPO = '/home/user/tbls'
GO = os.path.join(REPO, 'tbls')
RUST = os.path.join(REPO, 'rust/app/target/debug/tbls')
IMAGE = ('.svg', '.png', '.jpg')


def matrix(dsn, other=None, images=True, cfg=None):
    """The command matrix for one DSN. `other` is a second DSN whose doc is diffed against
    `dsn` (a real difference); `images` adds PNG renders (Go's WASM Graphviz runs out of
    memory on very large schemas); `cfg` is an extra YAML body appended to the config."""
    s = []
    for t in ('json', 'yaml', 'md', 'dot', 'plantuml', 'mermaid', 'config'):
        s.append(('out-' + t, ['out', '-t', t, dsn]))
    s.append(('out-xlsx', ['out', '-t', 'xlsx', '-o', 'out.xlsx', dsn]))
    s.append(('out-svg', ['out', '-t', 'svg', '-o', 'out.svg', dsn]))
    if images:
        s.append(('out-png', ['out', '-t', 'png', '-o', 'out.png', dsn]))
    s.append(('doc', ['doc', dsn, 'doc1']))
    s.append(('doc-again', ['doc', dsn, 'doc1']))          # exists: error
    s.append(('doc-force', ['doc', '-f', dsn, 'doc1']))
    s.append(('doc-mermaid', ['doc', '-t', 'mermaid', dsn, 'doc2']))
    if images:
        s.append(('doc-png', ['doc', '-t', 'png', dsn, 'doc3']))
    s.append(('diff-own-doc', ['diff', dsn, 'doc1']))
    if other:
        s.append(('doc-other', ['doc', '-t', 'mermaid', other, 'docother']))
        s.append(('diff-other-doc', ['diff', dsn, 'docother']))
        s.append(('diff-dsns', ['diff', dsn, other]))
    s.append(('lint-cfg', ['lint', '-c', 'cfg.yml']))
    # unrelatedTable with two or more hits prints in Go's random map order (a decline)
    s.append(('lint-cfg-related', ['lint', '-c', 'cfg2.yml']))
    s.append(('lint-dsn', ['lint', dsn, 'doc1']))
    s.append(('ls', ['ls', '--dsn', dsn]))
    s.append(('ls-cfg', ['ls', '-c', 'cfg.yml']))
    s.append(('coverage', ['coverage', dsn]))
    s.append(('coverage-json', ['coverage', '-t', 'json', dsn]))
    s.append(('cfg-out-json', ['out', '-t', 'json', '-c', 'cfg.yml']))
    s.append(('cfg-out-md', ['out', '-t', 'md', '-c', 'cfg.yml']))
    s.append(('cfg-doc', ['doc', '-c', 'cfg.yml']))
    s.append(('cfg-diff', ['diff', '-c', 'cfg.yml']))
    files = {'cfg.yml': config(dsn, cfg),
             'cfg2.yml': config(dsn, cfg).replace('  unrelatedTable:\n    enabled: true\n', '')}
    return s, files


def config(dsn, extra=None):
    y = ('dsn: %s\n' % json.dumps(dsn) +
         'docPath: cfgdoc\n'
         'format:\n  adjust: true\n  sort: true\n'
         'er:\n  format: mermaid\n  comment: true\n'
         'detectVirtualRelations:\n  enabled: true\n'
         'lint:\n'
         '  requireTableComment:\n    enabled: true\n'
         '  requireColumnComment:\n    enabled: true\n    exclude: [id]\n'
         '  requireIndexComment:\n    enabled: true\n'
         '  requireConstraintComment:\n    enabled: true\n'
         '  requireTableLabels:\n    enabled: true\n'
         '  unrelatedTable:\n    enabled: true\n'
         '  columnCount:\n    enabled: true\n    max: 5\n'
         '  requireColumns:\n    enabled: true\n    columns:\n      - name: created\n'
         '  duplicateRelations:\n    enabled: true\n'
         '  requireForeignKeyIndex:\n    enabled: true\n'
         '  labelStyleBigQuery:\n    enabled: true\n')
    return y + (extra or '')


def run_seq(binary, steps, files, env, norm, step_hook=None, timeout=300):
    """Runs `steps` in order in one fresh work directory; returns {step: result}."""
    work = tempfile.mkdtemp(prefix='fdm-')
    cwd = os.path.join(work, 'cwd'); os.makedirs(cwd)
    home = os.path.join(work, 'home'); os.makedirs(home)
    tmp = os.path.join(work, 'tmp'); os.makedirs(tmp)
    for name, body in files.items():
        p = os.path.join(work, name.replace('{{W}}/', ''))
        if not name.startswith('{{W}}/'):
            p = os.path.join(cwd, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w').write(body.replace('{{W}}', work))
    out = {}
    fb = os.path.join(work, 'fallback.log')
    try:
        for name, args in steps:
            before = snapshot(cwd)
            e = {'HOME': home, 'PATH': '/usr/bin:/bin', 'TMPDIR': tmp}
            e.update({k: v.replace('{{W}}', work) for k, v in env.items()})
            if binary == RUST:
                e['RUST_ANYTHING_FALLBACK_LOG'] = fb
            if os.path.exists(fb):
                os.remove(fb)
            a = [x.replace('{{W}}', work) for x in args]
            hook = step_hook(name, e) if step_hook else None
            t0 = time.time()
            try:
                p = subprocess.run([binary] + a, cwd=cwd, env=e, capture_output=True, timeout=timeout)
                so, se, code = p.stdout, p.stderr, p.returncode
            except subprocess.TimeoutExpired as x:
                so, se, code = x.stdout or b'', b'TIMEOUT', -999
            dt = time.time() - t0
            extra = hook() if hook else None
            declined = os.path.exists(fb) and os.path.getsize(fb) > 0
            after = snapshot(cwd)
            changed = {k: v for k, v in after.items() if before.get(k) != v}
            out[name] = {
                'stdout': norm(so.decode('utf-8', 'replace').replace(work, '{{W}}')),
                'stderr': norm(se.decode('utf-8', 'replace').replace(work, '{{W}}')),
                'code': code, 'declined': declined, 'secs': round(dt, 1),
                'files': {k: summarize(os.path.join(cwd, k)) for k in sorted(changed)},
                'extra': extra,
            }
            # go-graphviz's wazero compilation cache is the Go build's WASM Graphviz (ADR-009)
            leaked = [f for f in os.listdir(tmp) if f != 'go-graphviz']
            for f in leaked:  # Go's tbls.xlsx* temp-file leak (ADR-015), reproduced by Rust
                p = os.path.join(tmp, f)
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
            out[name]['tmp_leaks'] = sorted(re.sub(r'\d+$', 'N', f) for f in leaked)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return out


def snapshot(d):
    r = {}
    for root, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(root, f)
            st = os.stat(p)
            r[os.path.relpath(p, d)] = (st.st_size, st.st_mtime_ns)
    return r


def summarize(p):
    b = open(p, 'rb').read()
    low = p.lower()
    if low.endswith(IMAGE):
        return {'image': image_ok(low, b)}
    if low.endswith('.xlsx'):
        return {'xlsx': xlsx_canon(b)}
    return {'text': b.decode('utf-8', 'replace')}


def image_ok(name, b):
    try:
        if name.endswith('.svg'):
            root = ET.fromstring(b)
            ok = root.tag.endswith('svg') and len(list(root.iter())) > 3
            return 'svg ok' if ok else 'svg: no content'
        from PIL import Image
        im = Image.open(io.BytesIO(b)); im.load()
        fmt = {'.png': 'PNG', '.jpg': 'JPEG'}[os.path.splitext(name)[1]]
        if im.format != fmt or im.size[0] < 10 or im.size[1] < 10:
            return 'bad %s %s' % (im.format, im.size)
        return fmt.lower() + ' ok'
    except Exception as x:  # noqa: BLE001
        return 'broken: %s' % x


RID = re.compile(rb'rId[0-9]{15}[0-9a-z]{1,13}')


def xlsx_canon(b):
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
    except zipfile.BadZipFile:  # e.g. Go panicked while writing it: compare the raw bytes
        return [['not a zip', b.decode('latin-1')]]
    infos = z.infolist()
    ids = []
    for i in infos:
        if i.filename == 'xl/_rels/workbook.xml.rels':
            for m in RID.findall(z.read(i)):
                if m not in ids:
                    ids.append(m)

    def ren(data):
        return RID.sub(lambda m: b'rId@%d' % ids.index(m.group(0)) if m.group(0) in ids else b'rId@UNKNOWN', data)
    parts = []
    for i in infos:
        data = z.read(i)
        c = ren(data)
        parts.append([i.filename, list(i.date_time), i.compress_type, i.file_size if c == data else None,
                      i.external_attr, i.create_system, i.create_version, i.extract_version,
                      i.flag_bits, i.extra.hex(), i.comment.hex(),
                      i.CRC if c == data else None, c.decode('utf-8', 'replace')])
    return parts


def compare(g, r):
    """-> (status, details) with status in identical / declined / mismatch."""
    if r['declined']:
        return 'declined', r['stderr'][:200]
    d = []
    for k in ('stdout', 'stderr', 'code', 'tmp_leaks', 'extra'):
        if g[k] != r[k]:
            d.append(k)
    if set(g['files']) != set(r['files']):
        d.append('fileset %s' % sorted(set(g['files']) ^ set(r['files'])))
    for f in sorted(set(g['files']) & set(r['files'])):
        a, b = g['files'][f], r['files'][f]
        if f.lower().endswith(IMAGE):
            # an empty schema renders an empty graph on both sides ('svg: no content')
            empty = a['image'] == b['image'] == 'svg: no content'
            if not empty and not (a['image'].endswith(' ok') and b['image'].endswith(' ok') and a['image'] == b['image']):
                d.append('image %s go=%s rust=%s' % (f, a['image'], b['image']))
        elif a != b:
            d.append('file ' + f)
    return ('identical' if not d else 'mismatch'), d


def report(label, g, r, out, verbose=True):
    """Compares two run_seq results; prints mismatches; returns a tally dict."""
    t = {'identical': 0, 'declined': 0, 'mismatch': 0}
    for step in g:
        st, d = compare(g[step], r[step])
        t[st] += 1
        out.append({'source': label, 'step': step, 'status': st, 'details': d,
                    'go_code': g[step]['code'], 'go_secs': g[step]['secs'], 'rust_secs': r[step]['secs']})
        if st != 'identical' and verbose:
            print('  %-10s %s %s: %s' % (st.upper(), label, step, d))
            if 'stdout' in d or 'stderr' in d:
                import difflib
                for k in ('stdout', 'stderr'):
                    if g[step][k] != r[step][k]:
                        print(''.join(list(difflib.unified_diff(g[step][k].splitlines(1), r[step][k].splitlines(1), 'go', 'rust'))[:30]))
            for f in d:
                if f.startswith('file '):
                    import difflib
                    fn = f[5:]
                    a, b = g[step]['files'][fn], r[step]['files'][fn]
                    print(''.join(list(difflib.unified_diff(json.dumps(a, indent=0).splitlines(1), json.dumps(b, indent=0).splitlines(1), 'go', 'rust'))[:30]))
    return t
