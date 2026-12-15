"""Maintain the existing derived index from native commit diffs and CE Tags.

Checkpoints are disposable local JSON; native CE tags remain the only source of truth. Initial catch-up of an existing
index requires an explicit timestamp preceding the runtime cutover. Missing
libraries are scanned with fixed-commit directory pages; existing indexes are
neither cleared nor globally rebuilt.
"""
import argparse
import copy
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import posixpath
import stat
import time
from urllib.error import HTTPError

from .client import ResponseTooLarge, SearchUnavailable, normalize_path
from .documents import ancestor_paths
from .numbers import number_grams

logger = logging.getLogger(__name__)


def doc_id(repo_id, path):
    return repo_id + '-' + hashlib.sha1(path.encode('utf-8')).hexdigest()


def confirm(client, task):
    uid = task.get('taskUid') if isinstance(task, dict) else None
    if type(uid) is not int or uid < 0:
        raise SearchUnavailable('missing index task')
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        result = client.call('GET', '/tasks/' + str(uid))
        if result.get('uid') != uid or result.get('indexUid') != client.index_path.rsplit('/', 1)[-1]:
            raise SearchUnavailable('index task mismatch')
        if result.get('status') == 'succeeded':
            return
        if result.get('status') not in ('enqueued', 'processing'):
            raise SearchUnavailable('index task failed')
        time.sleep(.2)
    raise SearchUnavailable('index task timed out')


TAG_SWEEP_ITEMS = 200


def tag_labels(repo_id, references):
    """Read current CE labels for exactly the requested visible file/dir refs."""
    if not references:
        return {}
    from cloudfile_ext.v2.tag_reads import read
    try:
        records = read(repo_id, references)
        return {path: sorted({tag['tag_name'] for tag in records[(path, kind)]})
                for path, kind in references}
    except Exception as error:
        raise SearchUnavailable('native tag read unavailable') from error


class Indexer:
    def __init__(self, client, native):
        self.client, self.native = client, native

    def acknowledge(self, task):
        confirm(self.client, task)

    def remove(self, repo_id, path):
        predicate = 'repo_id = ' + json.dumps(repo_id)
        if path != '/':
            predicate += ' AND (path = ' + json.dumps(path, ensure_ascii=False) + ' OR dirs IN ' + json.dumps([path], ensure_ascii=False) + ')'
        self.acknowledge(self.client.call('POST', self.client.index_path + '/documents/delete', {'filter': predicate}))

    def upsert(self, repo, path, entry, tags):
        directory = stat.S_ISDIR(entry.mode)
        name = posixpath.basename(path)
        labels = tags.get(path, [None, []])[1]
        return dict(id=doc_id(repo.id, path), repo_id=repo.id, path=path, name=name,
                    object_type='dir' if directory else 'file', size=0 if directory else entry.size,
                    mtime=entry.mtime, extension=name.rsplit('.', 1)[-1].lower() if not directory and '.' in name else '',
                    tags=labels, number_grams=number_grams(name, labels), dirs=ancestor_paths(path), content='')

    def publish(self, documents):
        if documents:
            self.acknowledge(self.client.call('PUT', self.client.index_path + '/documents', documents))

    def scan_slice(self, repo, progress, max_pages=10):
        """Index at most max_pages native directory windows from one fixed HEAD.

        The caller checkpoints the resulting stack only after Meili confirms
        every upsert. Replaying a batch after a crash is safe: doc IDs are
        deterministic. No whole-library traversal in one background tick.
        """
        head, pending = progress.get('head'), progress.get('pending')
        if (not isinstance(head, str) or len(head) != 40 or
                any(c not in '0123456789abcdef' for c in head) or
                not isinstance(pending, list) or len(pending) > 10000 or
                type(max_pages) is not int or not 1 <= max_pages <= 100):
            raise SearchUnavailable('invalid initial index checkpoint')
        scanned = 0
        while pending and scanned < max_pages:
            frame = pending[-1]
            if not isinstance(frame, dict) or set(frame) not in ({'path', 'offset'}, {'path', 'offset', 'names'}):
                raise SearchUnavailable('invalid initial index frame')
            parent, offset = normalize_path(frame['path']), frame['offset']
            if type(offset) is not int or not 0 <= offset <= 2147483447:
                raise SearchUnavailable('invalid initial index offset')
            entries = self.native.list_dir_by_commit_and_path(repo.id, head, parent, offset, 200)
            if entries is None or len(entries) > 200:
                raise SearchUnavailable('native directory snapshot unavailable')
            documents, subdirs, seen = [], [], set()
            refs = []
            selected = frame.get('names')
            selected_set = set(selected) if selected is not None else None
            matched = []
            for entry in entries:
                name = getattr(entry, 'obj_name', None)
                if (not isinstance(name, str) or not name or name in ('.', '..') or
                        '/' in name or '\\' in name):
                    raise SearchUnavailable('invalid native directory name')
                if name in seen:
                    raise SearchUnavailable('duplicate native entry name')
                seen.add(name)
                if selected_set is not None and name not in selected_set:
                    continue
                matched.append(entry)
                child = normalize_path(posixpath.join(parent, name))
                if stat.S_ISDIR(entry.mode):
                    subdirs.append(child)
                    kind = 'dir'
                elif stat.S_ISREG(entry.mode):
                    kind = 'file'
                else:
                    raise SearchUnavailable('unsupported native object')
                refs.append((child, kind))
            if 'prune_against' in progress:
                # Traverse the old tree; a replacement of either kind at the target
                # path owns the same document id and must survive.
                target = progress['prune_against']
                stale = [doc_id(repo.id, child) for child, _ in refs
                         if not self.native.get_file_id_by_commit_and_path(repo.id, target, child)
                         and not self.native.get_dir_id_by_commit_and_path(repo.id, target, child)]
                if stale:
                    self.acknowledge(self.client.call('POST', self.client.index_path +
                                                      '/documents/delete-batch', stale))
            else:
                tags = tag_labels(repo.id, refs)
                for entry, (child, _) in zip(matched, refs):
                    documents.append(self.upsert(repo, child, entry, {child: [None, tags[child]]}))
                self.publish(documents)
            # Mutate the stack only after the async Meilisearch task is
            # confirmed. On failure the next run can safely repeat the page.
            remaining = sorted(selected_set - seen) if selected_set is not None else None
            if remaining and len(entries) < 200:
                raise SearchUnavailable('diff target missing from pinned directory')
            pending.pop()
            if len(entries) == 200 and remaining != []:
                pending.append(dict(frame, offset=offset + 200, **({'names': remaining} if remaining is not None else {})))
            pending.extend(dict(path=child, offset=0) for child in reversed(subdirs))
            if len(pending) > 10000:
                raise SearchUnavailable('initial index traversal too wide')
            scanned += 1
        return not pending

    def sweep(self, repo, after):
        """Keyset-scan at most 200 sparse native UUID rows per repo per tick.

        No full-library tag snapshot and no upper bound on library file count.
        Retaining native FileUUIDMap rows allows later passes to clear deleted
        tag labels. Search remains eventually consistent.
        """
        from seahub.tags.models import FileUUIDMap
        if not isinstance(after, str) or len(after) > 36:
            raise SearchUnavailable('invalid native tag cursor')
        query = FileUUIDMap.objects.filter(repo_id=repo.id)
        if after:
            query = query.filter(uuid__gt=after)
        page = list(query.order_by('uuid').values_list(
            'uuid', 'parent_path', 'filename', 'is_dir')[:TAG_SWEEP_ITEMS])
        if not page:
            return ''
        refs = [(normalize_path(posixpath.join(parent, filename)),
                 'dir' if is_dir else 'file')
                for _, parent, filename, is_dir in page]
        labels = tag_labels(repo.id, refs)
        paths = {doc_id(repo.id, path): path for path, _ in refs}
        rows = self.client.call('POST', self.client.index_path + '/documents/fetch',
                                dict(ids=list(paths), fields=['id', 'name', 'tags'], limit=len(paths)))['results']
        documents = []
        for row in rows:
            path = paths[row['id']]
            if row['name'] != posixpath.basename(path):
                raise SearchUnavailable('tag document mismatch')
            tags = labels[path]
            if row.get('tags') != tags:
                documents.append(dict(id=row['id'], tags=tags, number_grams=number_grams(row['name'], tags)))
        self.publish(documents)
        return str(page[-1][0])

    def baseline(self, repo, timestamp):
        probe = self.client.call('POST', self.client.index_path + '/documents/fetch',
                                 {'filter': 'repo_id = ' + json.dumps(repo.id), 'limit': 1, 'fields': ['id']})
        if not probe['results']:
            return None
        if not timestamp:
            raise SearchUnavailable('existing index needs an explicit bootstrap-before timestamp')
        for offset in range(0, 10000, 100):
            commits = self.native.get_commit_list(repo.id, offset, 100)
            if commits is None:
                raise SearchUnavailable('native commit history unavailable')
            for commit in commits:
                if commit.ctime <= timestamp:
                    return commit.id
            if len(commits) < 100:
                return None
        raise SearchUnavailable('bootstrap commit budget exceeded')

    def plan(self, repo, old):
        target = repo.head_cmmt_id
        changes = self.native.diff_commits(repo.id, old, target, 1)
        if changes is None:
            raise SearchUnavailable('native commit diff unavailable')
        if len(changes) > 10000:
            # Try one smaller interval on the actual first-parent chain. Recent
            # history can include other branches; never infer ancestry by time.
            commits = self.native.get_commit_list(repo.id, 0, 200) or []
            parents = {c.id: c.parent_id for c in commits}
            chain, tip = [], target
            while tip != old and tip in parents and tip not in chain:
                chain.append(tip)
                tip = parents[tip]
            if tip == old and len(chain) > 1:
                target = chain[len(chain) // 2]
                changes = self.native.diff_commits(repo.id, old, target, 1)
                if changes is None:
                    raise SearchUnavailable('native commit diff unavailable')
        if len(changes) > 10000:
            # Keep the existing index online. Reconcile only this library,
            # publishing the target before pruning obsolete source paths.
            return dict(head=target, pending=[dict(path='/', offset=0)], prune_from=old)
        deletes, parents = set(), {}
        for change in changes:
            path = normalize_path('/' + change.name)
            status = change.status
            # Older CE RPCs omit the directory-rename status. Verify both snapshots
            # before treating an unknown diff as a destructive subtree move.
            if status is None and getattr(change, 'new_name', None):
                dest = normalize_path('/' + change.new_name)
                lookup = self.native.get_dir_id_by_commit_and_path
                if path != dest and '/' not in (path, dest):
                    source = lookup(repo.id, old, path)
                    if source and source == lookup(repo.id, target, dest):
                        status = 'mov'
            if status in ('del', 'deldir', 'mov'):
                deletes.add(path)
            if status == 'mov':
                path = normalize_path('/' + change.new_name)
            elif status not in ('add', 'mod', 'newdir'):
                if status in ('del', 'deldir'):
                    continue
                raise SearchUnavailable('unsupported native diff')
            parent, name = posixpath.split(path)
            parents.setdefault(parent, set()).add(name)
        return dict(head=target, deletes=sorted(deletes),
                    pending=[dict(path=p, offset=0, names=sorted(names))
                             for p, names in sorted(parents.items())])


class FileSlice(Indexer):
    """A file slice emits at most one ordered write; poll it on a later turn."""
    uid = None

    def acknowledge(self, task):
        uid = task.get('taskUid') if isinstance(task, dict) else None
        if type(uid) is not int or uid < 0 or self.uid is not None:
            raise SearchUnavailable('invalid file slice task')
        self.uid = uid


def file_turn(indexer, repo, saved, bootstrap_before, persist):
    waiting = saved.get('waiting')
    if waiting:
        uid = waiting['uid']
        try:
            result = indexer.client.call('GET', '/tasks/' + str(uid))
        except SearchUnavailable as error:
            if isinstance(error.__cause__, HTTPError) and error.__cause__.code == 404:
                del saved['waiting']  # Task history expired; replay the pinned page.
            raise
        if result.get('uid') != uid or result.get('indexUid') != indexer.client.index_path.rsplit('/', 1)[-1]:
            raise SearchUnavailable('index task mismatch')
        if result.get('status') in ('enqueued', 'processing'):
            return
        if result.get('status') != 'succeeded':
            if result.get('status') in ('failed', 'canceled'):
                del saved['waiting']  # Retry the same pinned page.
            raise SearchUnavailable('index task not confirmed')
        saved.update(saved.pop('waiting')['after'])
        if saved.get('completed'):
            del saved[saved.pop('completed')]
        return
    saved.setdefault('tag_cursor', '')
    if not saved.get('head') and 'initial' not in saved:
        old = indexer.baseline(repo, bootstrap_before)
        if old:
            saved['head'] = old
        else:
            saved['initial'] = dict(head=repo.head_cmmt_id, pending=[dict(path='/', offset=0)])
    key = 'initial' if 'initial' in saved else 'delta'
    if key not in saved:
        saved[key] = indexer.plan(repo, saved['head'])
    persist()  # If submission succeeds before uid persistence, replay this exact page.
    progress = copy.deepcopy(saved[key])
    after = {key: progress}
    if progress.get('deletes'):
        indexer.remove(repo.id, progress['deletes'].pop())
    elif indexer.scan_slice(repo, progress, 1):
        if 'prune_from' in progress:
            after = {key: dict(head=progress['prune_from'], prune_against=progress['head'],
                               pending=[dict(path='/', offset=0)])}
        else:
            after = dict(head=progress.get('prune_against', progress['head']), completed=key)
    if indexer.uid is not None:
        saved['waiting'] = dict(uid=indexer.uid, after=after)
    else:
        saved.update(after)
        if saved.get('completed'):
            del saved[saved.pop('completed')]


def tick(client, native, checkpoint, bootstrap_before=0, catalog=None, interval=60):
    """Discover all native heads before spending a bounded turn on file work."""
    from django.db import close_old_connections
    close_old_connections()
    path = Path(checkpoint)
    state = json.loads(path.read_text()) if path.exists() else {}
    indexer, offset, present, eligible = Indexer(client, native), 0, set(), {}
    def persist():
        temporary = path.with_suffix('.tmp')
        temporary.write_text(json.dumps(state, ensure_ascii=False))
        temporary.replace(path)

    if catalog is None:
        catalog = {}
    if time.monotonic() >= catalog.get('expires', 0):
        while True:
            repos = native.get_repo_list(offset, 100)
            if repos is None:
                raise SearchUnavailable('native library list unavailable')
            for repo in repos:
                present.add(repo.id)
                if not repo.is_virtual and not repo.encrypted:
                    eligible[repo.id] = repo
            offset += len(repos)
            if len(repos) < 100:
                break

        catalog.update(present=present, eligible=eligible, expires=time.monotonic() + interval)
    else:
        present, eligible = catalog['present'], catalog['eligible']

    now = time.time()
    retired = state.keys() - present
    failed = 0
    # Isolate stale-library cleanup failures from active file indexing.
    for rid in sorted(retired, key=lambda key: state[key].get('served', 0)):
        if state[rid].get('retry_after', 0) > now:
            continue
        try:
            indexer.remove(rid, '/')
            del state[rid]
        except Exception:
            state[rid].update(served=now, retry_after=now + 60)
            failed += 1
            logger.exception('Retired index cleanup failed for %s', rid)
        persist()
        break

    def dirty(repo):
        saved = state.get(repo.id, {})
        return ('waiting' in saved or 'initial' in saved or 'delta' in saved or
                saved.get('head') != repo.head_cmmt_id)

    work = sorted((r for r in eligible.values() if dirty(r)),
                  key=lambda r: state.get(r.id, {}).get('served', 0))
    inflight = sum(1 for rid in eligible if state.get(rid, {}).get('waiting'))
    deadline = time.monotonic() + 2
    for repo in work:
        saved = state.setdefault(repo.id, {})
        if saved.get('retry_after', 0) > now:
            continue
        saved.setdefault('dirty_since', now)
        try:
            if 'waiting' not in saved and inflight >= 8:
                continue
            before = 'waiting' in saved
            file_turn(FileSlice(client, native), repo, saved, bootstrap_before, persist)
            inflight += int('waiting' in saved) - int(before)
            saved.pop('retry_after', None)
            if not dirty(repo):
                saved.pop('dirty_since', None)
        except Exception:
            failed += 1
            saved['retry_after'] = now + 60
            logger.exception('File index catch-up failed for %s', repo.id)
        saved['served'] = time.time()
        persist()
        if time.monotonic() >= deadline:
            break

    # One tag page per pass. Never mix a live sweep with a pinned file delta.
    idle = [r for r in eligible.values() if state.get(r.id, {}).get('head')
            and not {'initial', 'delta', 'waiting'}.intersection(state[r.id])
            and state[r.id].get('retry_after', 0) <= now]
    if idle and inflight < 8:
        repo = min(idle, key=lambda r: state[r.id].get('tag_served', 0))
        saved = state[repo.id]
        try:
            tags = FileSlice(client, native)
            cursor = tags.sweep(repo, saved.get('tag_cursor', ''))
            if tags.uid is None:
                saved['tag_cursor'] = cursor
            else:
                saved['waiting'] = dict(uid=tags.uid, after=dict(tag_cursor=cursor))
        except Exception:
            failed += 1
            logger.exception('Tag index sweep failed for %s', repo.id)
        saved['tag_served'] = time.time()
        persist()
    backlog = sum(dirty(r) for r in eligible.values())
    retrying = sum(s.get('retry_after', 0) > now for s in state.values())
    oldest = max((now - s['dirty_since'] for s in state.values() if 'dirty_since' in s), default=0)
    logger.info('CF_SEARCH_INDEX status=%s backlog=%d failures=%d retrying=%d oldest_observed_s=%d',
                'PARTIAL' if failed or retrying else 'OK', backlog, failed, retrying, max(0, oldest))
    return any(dirty(r) and state.get(r.id, {}).get('retry_after', 0) <= now
               for r in eligible.values())


def backfill_number_search(client):
    """Upgrade existing derived documents while holding the index writer lock."""
    settings = client.index_path + '/settings/filterable-attributes'
    fields = client.call('GET', settings)
    if 'number_grams' not in fields:
        confirm(client, client.call('PUT', settings, [*fields, 'number_grams']))
    batch_size = 100
    while True:
        try:
            page = client.call('POST', client.index_path + '/documents/fetch', {
                'filter': 'number_grams NOT EXISTS', 'fields': ['id', 'name', 'tags'], 'limit': batch_size})
        except ResponseTooLarge:
            if batch_size == 1:
                raise
            batch_size = max(1, batch_size // 2)
            continue
        rows = page['results']
        if not rows:
            return
        updates = [dict(id=row['id'], number_grams=number_grams(row['name'], row.get('tags') or []))
                   for row in rows]
        confirm(client, client.call('PUT', client.index_path + '/documents', updates))


def main():
    import django
    django.setup()
    from seaserv import seafile_api
    from .http import configured_client
    parser = argparse.ArgumentParser()
    parser.add_argument('--checkpoint', required=True)
    parser.add_argument('--backfill-number-search', action='store_true',
                        help='upgrade the derived number index and exit')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--bootstrap-before', type=int, default=int(os.environ.get('CF_SEARCH_BOOTSTRAP_BEFORE', '0')))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    os.umask(0o077)
    from django.conf import settings
    interval = max(15, int(getattr(settings, 'CF_SEARCH_INDEX_INTERVAL', 60)))
    with open(args.checkpoint + '.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.backfill_number_search:
            backfill_number_search(configured_client())
            return
        catalog = {}
        while True:
            started = time.monotonic()
            try:
                backlog = tick(configured_client(), seafile_api, args.checkpoint,
                               args.bootstrap_before, catalog, interval)
                logger.info('CF_SEARCH_INDEX duration_ms=%d',
                            int((time.monotonic() - started) * 1000))
            except Exception:
                backlog = False
                logger.exception('CF_SEARCH_INDEX status=FAILED; file services remain independent')
            if args.once:
                break
            time.sleep(1 if backlog else interval)


if __name__ == '__main__':
    main()
