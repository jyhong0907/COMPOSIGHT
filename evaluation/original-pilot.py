"""Read-only pilot of public Composer lockfiles. Never install or execute packages."""
import collections
import concurrent.futures
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
ROOT.mkdir(parents=True, exist_ok=True)
PROJECTS = ['symfony/demo', 'grokability/snipe-it', 'getgrav/grav', 'wallabag/wallabag', 'matomo-org/matomo']


def fetch(url):
    cache = ROOT / 'metadata-cache'
    cache.mkdir(exist_ok=True)
    path = cache / (hashlib.sha256(url.encode()).hexdigest() + '.json')
    if path.exists():
        return path.read_bytes()
    request = urllib.request.Request(url, headers={'User-Agent': 'Composer-FYP-read-only-pilot/1.0'})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                data = response.read()
                path.write_bytes(data)
                return data
        except urllib.error.HTTPError as error:
            if error.code < 500:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(attempt + 1)
    raise RuntimeError('Request failed after retries')


def git_refs(repo, patterns):
    result = subprocess.run(['git', 'ls-remote', 'https://github.com/' + repo + '.git', *patterns],
                            capture_output=True, text=True, timeout=60, check=True)
    return dict(line.split('\t', 1)[::-1] for line in result.stdout.splitlines() if '\t' in line)


def snapshot(repo):
    sha = git_refs(repo, ['HEAD'])['HEAD']
    base = 'https://raw.githubusercontent.com/' + repo + '/' + sha + '/'
    raw = fetch(base + 'composer.lock')
    path = ROOT / (repo.replace('/', '--') + '.lock')
    path.write_bytes(raw)
    config = json.loads(fetch(base + 'composer.json'))
    lock = json.loads(raw)
    rows = []
    for section in ['packages', 'packages-dev']:
        for package in lock.get(section, []):
            rows.append({'project': repo, 'section': section, 'package': package})
    return {'repository': repo, 'commit': sha, 'lockfile_url': base + 'composer.lock',
            'lockfile_sha256': hashlib.sha256(raw).hexdigest(), 'repositories': config.get('repositories', []),
            'entries': len(rows)}, rows


def expanded_versions(document, name):
    versions = document.get('packages', {}).get(name, [])
    if document.get('minified') != 'composer/2.0':
        return versions
    expanded = []
    previous = {}
    for delta in versions:
        current = previous.copy()
        for key, value in delta.items():
            if value == '__unset':
                current.pop(key, None)
            else:
                current[key] = value
        expanded.append(current)
        previous = current
    return expanded


def metadata(key):
    name, development = key
    url = 'https://repo.packagist.org/p2/' + name + ('~dev' if development else '') + '.json'
    try:
        versions = expanded_versions(json.loads(fetch(url)), name)
        return key, {'url': url, 'versions': versions}
    except Exception as error:
        return key, {'url': url, 'error': str(error)}


def development(version):
    return version.startswith('dev-') or version.endswith('-dev')


def version_key(version):
    return version.removeprefix('v')


def github_repo(url):
    match = re.match(r'^(?:https?://|git://|git@)github\.com[:/]([^/]+/[^/#?]+)', url)
    if match:
        return match.group(1).removesuffix('.git').lower()
    return None


def analyze(row, records):
    package = row['package']
    name, version = package['name'], package['version']
    source, dist = package.get('source') or {}, package.get('dist') or {}
    record = records[(name, development(version))]
    result = {'project': row['project'], 'section': row['section'], 'name': name, 'version': version,
              'source': source, 'dist': dist, 'development': development(version),
              'github_repository': github_repo(source.get('url', '')), 'metadata_url': record['url']}
    if 'error' in record:
        result.update(status='metadata_unavailable', error=record['error'])
        return result
    candidates = [item for item in record['versions'] if version_key(item['version']) == version_key(version)]
    if len(candidates) != 1:
        result.update(status='version_not_uniquely_found', candidate_count=len(candidates))
        return result
    official = candidates[0]
    result['registry'] = {key: official.get(key) for key in ['version', 'source', 'dist']}
    expected_source, expected_dist = official.get('source') or {}, official.get('dist') or {}
    differences = []
    for field in ['url', 'reference']:
        left, right = source.get(field), expected_source.get(field)
        if left != right:
            differences.append('source.' + field)
    for field in ['url', 'reference', 'shasum']:
        left, right = dist.get(field) or None, expected_dist.get(field) or None
        if left != right:
            differences.append('dist.' + field)
    result.update(status='records_agree' if not differences else 'record_differences', differences=differences)
    return result


def tag_check(row):
    version = version_key(row['version'])
    refs = ['refs/tags/' + item + suffix for item in [version, 'v' + version] for suffix in ['', '^{}']]
    try:
        remote = git_refs(row['github_repository'], refs)
        commits = {tag: remote.get(tag + '^{}', sha) for tag, sha in remote.items() if not tag.endswith('^{}')}
        expected = row['source'].get('reference')
        return {'name': row['name'], 'version': row['version'], 'repository': row['github_repository'],
                'lock_commit': expected, 'tag_commits': commits,
                'status': 'matching_tag_found' if expected in commits.values() else
                          ('tag_mismatch' if commits else 'candidate_tags_not_found')}
    except Exception as error:
        return {'name': row['name'], 'version': row['version'], 'status': 'query_error', 'error': str(error)}


def main():
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    projects, rows, failures = [], [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futures = {pool.submit(snapshot, repo): repo for repo in PROJECTS}
        for future in concurrent.futures.as_completed(futures):
            try:
                project, packages = future.result()
                projects.append(project)
                rows.extend(packages)
                print('Snapshot:', project['repository'], project['entries'], flush=True)
            except Exception as error:
                failures.append({'project': futures[future], 'error': str(error)})
    keys = sorted({(row['package']['name'], development(row['package']['version'])) for row in rows})
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        records = dict(pool.map(metadata, keys))
    results = [analyze(row, records) for row in rows]
    candidates = {}
    for row in results:
        if row['github_repository'] and not row['development'] and row['status'] == 'records_agree':
            candidates[(row['name'], row['version'])] = row
    # Deterministic small GitHub sample. Coverage is reported separately from full registry comparison.
    selected = sorted(candidates.values(), key=lambda row: hashlib.sha256(
        (row['name'] + '@' + row['version']).encode()).hexdigest())[:20]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        tags = list(pool.map(tag_check, selected))
    summary = {}
    for project in projects:
        selected_rows = [row for row in results if row['project'] == project['repository']]
        summary[project['repository']] = {
            'entries': len(selected_rows), 'production': sum(row['section'] == 'packages' for row in selected_rows),
            'development_only': sum(row['section'] == 'packages-dev' for row in selected_rows),
            'github_source': sum(bool(row['github_repository']) for row in selected_rows),
            'development_versions': sum(row['development'] for row in selected_rows),
            'nonempty_lockfile_shasum': sum(bool(row['dist'].get('shasum')) for row in selected_rows),
            'nonempty_registry_shasum': sum(bool((row.get('registry', {}).get('dist') or {}).get('shasum')) for row in selected_rows),
            'statuses': dict(collections.Counter(row['status'] for row in selected_rows))}
    output = {'started_utc': started, 'completed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'method': 'Convenience sample of five public applications at pinned HEAD commits; both lockfile groups included. '
                        'Packagist p2 metadata expanded; version matching removes leading v only. '
                        'Only 20 deterministic stable GitHub package-version pairs checked against candidate tags version/vVersion. '
                        'No archives, malware, package code execution, attestation coverage measurement, or user study.',
              'projects': projects, 'snapshot_failures': failures, 'summary': summary,
              'registry_queries': len(keys), 'tag_summary': dict(collections.Counter(item['status'] for item in tags)),
              'tag_checks': tags, 'results': results}
    (ROOT / 'results.json').write_text(json.dumps(output, indent=2), encoding='utf-8')
    print(json.dumps({'summary': summary, 'snapshot_failures': failures, 'tag_summary': output['tag_summary']}, indent=2))


if __name__ == '__main__':
    main()
