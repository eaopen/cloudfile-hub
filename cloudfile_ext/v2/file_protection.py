"""Permanent file protection for selected native repositories.

Independent from ACL and Checkout. A protected row identifies a canonical
repository path and its immutable native file version. Native fileservers
enforce it at Branch(master) publication; Hub handles management and display.
"""
import hashlib
import posixpath
import re
from uuid import UUID

from django.db import connection, transaction
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from seahub.api2.authentication import TokenAuthentication, SessionAuthentication
from seaserv import seafile_api
from seahub.utils.db_api import SeafileDB

from .acl_policy import canonical_path
from .acl_runtime import Authority
from .repo_feature import enabled

MAX_BATCH = 200
MAX_DISPLAY = 1000
MAX_SUBTREE = 50
HEX40 = re.compile(r'[0-9a-f]{40}\Z')


class ProtectionUnavailable(Exception):
    pass


def _uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("canonical repository UUID required")
    return value


def _path(value):
    path = canonical_path(value)
    if path == '/' or path.endswith('/') or len(path.encode('utf-8')) > 4096:
        raise ValueError("regular file path required")
    return path


def selected(repo_id):
    return enabled(_uuid(repo_id), 'protection')


def _tables():
    name = SeafileDB().db_name
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_]{1,64}', name):
        raise ProtectionUnavailable("native schema unavailable")
    quote = chr(96)
    return tuple(f'{quote}{name}{quote}.{quote}{table}{quote}' for table in
                 ('cf_file_protection', 'cf_audit_event', 'Branch'))


def _direct_rows(repo_id, paths):
    """Read sparse records through the repository/path hash index."""
    hashes = {hashlib.sha256(p.encode('utf-8')).digest(): p for p in paths}
    if not hashes:
        return {}
    protection_table, _, _ = _tables()
    rows = []
    keys = list(hashes)
    with connection.cursor() as cursor:
        for start in range(0, len(keys), MAX_BATCH):
            window = keys[start:start + MAX_BATCH]
            placeholders = ','.join(['%s'] * len(window))
            cursor.execute(
                f'SELECT path_hash,path,file_id FROM {protection_table} '
                f'WHERE repo_id=%s AND path_hash IN ({placeholders})',
                [repo_id, *window])
            rows.extend(cursor.fetchall())
    result = {}
    for key, path, file_id in rows:
        key = bytes(key)
        if hashes.get(key) != path or key in result:
            raise ProtectionUnavailable("file protection state inconsistent")
        result[key] = file_id
    return {hashes[key]: value for key, value in result.items()}


def _scopes(repo_id, paths):
    if len(paths) > MAX_DISPLAY:
        raise ValueError("invalid protection batch")
    parents = {}
    for path in paths:
        canonical_path(path)
        part = path
        while part != '/' and part not in parents:
            parent = posixpath.dirname(part)
            parents[part] = parent
            part = parent
    rows = _direct_rows(repo_id, parents)
    scopes = {'/': (None, None)}
    for part in sorted(parents, key=len):
        direct, inherited = scopes[parents[part]]
        scopes[part] = (rows.get(part), direct or inherited)
    return {p: scopes[p] for p in paths}


def view_scopes(repo_id, repo, paths):
    origin = _uuid(repo.origin_repo_id) if repo.is_virtual else repo_id
    root = canonical_path(repo.origin_path) if repo.is_virtual else '/'
    mapped = [root if p == '/' else canonical_path(posixpath.join(root, canonical_path(p).lstrip('/')))
              for p in paths]
    supported = selected(origin)
    scopes = _scopes(origin, mapped) if supported else {}
    return supported, {p: scopes.get(q, (None, None)) for p, q in zip(paths, mapped)}


def read_batch(repo_id, paths):
    """Effective protection for callers which have already checked read access."""
    if not selected(repo_id):
        return {}
    return {path: direct or inherited for path, (direct, inherited) in _scopes(repo_id, paths).items()
            if direct or inherited}


def _reply(data, status=200):
    out = Response(data, status=status)
    out['Cache-Control'] = 'no-store'
    return out


def read_subtree(repo_id, path, limit=MAX_SUBTREE):
    """Protected files at or below one directory, ordered by path.

    Why: the native fence rejects any commit whose diff reaches a protected
    path, so renaming or deleting an ancestor directory fails with a generic
    520 from the fileserver. Callers need the concrete blocker to explain it.
    """
    if not selected(repo_id):
        return []
    protection_table, _, _ = _tables()
    prefix = '/' if path == '/' else path + '/'
    with connection.cursor() as cursor:
        cursor.execute(
            f'SELECT path,entry_type FROM {protection_table} '
            f'WHERE repo_id=%s AND (path=%s OR LEFT(path,%s)=%s) '
            f'ORDER BY path LIMIT {int(limit)}',
            [repo_id, path, len(prefix), prefix])
        return cursor.fetchall()


def _admin(user):
    if not user.is_active or not user.is_staff:
        raise PermissionError("platform administrator required")
    permissions = getattr(user, 'admin_permissions', None)
    if permissions is None or not permissions.can_manage_library():
        raise PermissionError("library management permission required")


def _object_version(repo_id, path, kind, *, allow_virtual=False, repo=None):
    if repo is None:
        repo = seafile_api.get_repo(repo_id)
    if repo is None or (repo.is_virtual and not allow_virtual) or repo.encrypted or repo.version != 1:
        raise ValueError("unsupported native repository")
    head = getattr(repo, 'head_cmmt_id', None)
    if not HEX40.fullmatch(str(head)):
        raise ProtectionUnavailable("native repository head unavailable")
    lookup = (seafile_api.get_dir_id_by_commit_and_path if kind == 'dir'
              else seafile_api.get_file_id_by_commit_and_path)
    object_id = lookup(repo_id, head, path)
    if object_id is None:
        raise FileNotFoundError("object missing")
    if not HEX40.fullmatch(str(object_id)):
        raise ProtectionUnavailable("native object version unavailable")
    return object_id, head


def _regular_file(repo_id, path):
    return _object_version(repo_id, path, 'file')


def _virtual_views_current(cursor, branch_table, repo_id, path, file_id, kind='file', origin_head=None):
    """Origin Branch is held: virtual publishers take it before their Branch.

    An accepted virtual write may still be awaiting native merge. Do not freeze
    the old origin version during that interval. Read immutable virtual commits,
    not cached HEAD metadata, and never alter Checkout leases.
    """
    virtual_table = branch_table.rsplit('.', 1)[0] + '.`VirtualRepo`'
    cursor.execute(
        f"SELECT v.repo_id,v.path,b.commit_id FROM {virtual_table} v "
        f"LEFT JOIN {branch_table} b ON b.repo_id=v.repo_id AND b.name='master' "
        "WHERE v.origin_repo=%s ORDER BY v.repo_id LIMIT 1001 FOR UPDATE", [repo_id])
    rows = cursor.fetchall()
    if len(rows) > 1000:
        raise ProtectionUnavailable("too many virtual views to verify")
    for virtual_id, prefix, head in rows:
        if not isinstance(prefix, str) or canonical_path(prefix) != prefix:
            raise ProtectionUnavailable("invalid virtual path")
        expected = file_id
        if prefix == path:
            relative = '/'
        elif prefix == '/' or path.startswith(prefix + '/'):
            relative = path[len(prefix):] if prefix != '/' else path
        elif kind == 'dir' and prefix.startswith(path + '/'):
            relative = '/'
            expected = seafile_api.get_dir_id_by_commit_and_path(repo_id, origin_head, prefix)
            if not expected:
                return False
        else:
            continue
        if not HEX40.fullmatch(str(head)):
            raise ProtectionUnavailable("virtual head unavailable")
        lookup = (seafile_api.get_dir_id_by_commit_and_path if kind == 'dir'
                  else seafile_api.get_file_id_by_commit_and_path)
        if lookup(virtual_id, head, relative) != expected:
            return False
    return True


def _state_change(user, body, protect, *, v2=False):
    version_key = 'expected_object_id' if v2 else 'expected_file_id'
    fields = {'repo_id', 'path', version_key}
    if v2:
        fields.add('entry_type')
    if not isinstance(body, dict) or set(body) != fields:
        raise ValueError("explicit native file version required")
    repo_id, path = _uuid(body['repo_id']), _path(body['path'])
    kind = body.get('entry_type', 'file')
    if kind not in ('file', 'dir'):
        raise ValueError("invalid entry type")
    expected = body[version_key]
    if not isinstance(expected, str) or not HEX40.fullmatch(expected):
        raise ValueError("expected_file_id invalid")
    _admin(user)
    if not selected(repo_id):
        return _reply({'code': 'PROTECTION_NOT_ENABLED'}, 409)
    if not Authority(user.username).effective(repo_id, path, kind).can_read:
        raise PermissionError("native file read denied")
    file_id, original_head = (_regular_file(repo_id, path) if kind == 'file' else _object_version(repo_id, path, kind))
    if file_id != expected:
        return _reply({'code': 'FILE_VERSION_CHANGED'}, 409)
    table, audit_table, branch_table = _tables()
    digest = hashlib.sha256(path.encode('utf-8')).digest()
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT commit_id FROM {branch_table} WHERE repo_id=%s AND name='master' FOR UPDATE",
                [repo_id])
            row = cursor.fetchone()
            if row is None or row[0] != original_head:
                return _reply({'code': 'FILE_VERSION_CHANGED'}, 409)
            if not enabled(repo_id, 'protection', locked=True):
                return _reply({'code': 'PROTECTION_NOT_ENABLED'}, 409)
            if _scopes(repo_id, [path])[path][1]:
                return _reply({'code': 'INHERITED_PROTECTION'}, 409)
            if protect and not _virtual_views_current(cursor, branch_table, repo_id, path, file_id, kind, original_head):
                return _reply({'code': 'VIRTUAL_REPO_SYNC_PENDING'}, 409)
            cursor.execute(
                f'SELECT file_id,path,entry_type FROM {table} WHERE repo_id=%s AND path_hash=%s FOR UPDATE',
                [repo_id, digest])
            current = cursor.fetchone()
            if current and (current[1] != path or current[2] != kind):
                raise ProtectionUnavailable("protection hash collision")
            if protect:
                if current and current[0] != file_id:
                    return _reply({'code': 'PROTECTION_CONFLICT'}, 409)
                if current is None:
                    cursor.execute(
                        f'INSERT INTO {table}(repo_id,path_hash,path,file_id,entry_type,protected_by,protected_at) '
                        f'VALUES (%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP(6))',
                        [repo_id, digest, path, file_id, kind, user.username])
            elif current is not None:
                cursor.execute(f'DELETE FROM {table} WHERE repo_id=%s AND path_hash=%s',
                               [repo_id, digest])
            if (protect and current is None) or (not protect and current is not None):
                cursor.execute(
                    f'INSERT INTO {audit_table}(repo_id,object_type,object_id,operation,operator,source,'
                    f'source_path,path_hash,commit_id,result,occurred_at) '
                    f"VALUES (%s,%s,%s,%s,%s,'web',%s,%s,%s,'success',UTC_TIMESTAMP(6))",
                    [repo_id, kind, file_id, kind + ('_protect' if protect else '_unprotect'),
                     user.username, path if len(path) <= 1000 else None, digest, original_head])
    if v2:
        return _reply({'protected': protect, 'direct': protect, 'inherited': False,
                       'entry_type': kind, 'object_id': file_id})
    return _reply({'protected': protect, 'file_id': file_id})


def _failure(err):
    if isinstance(err, (ValueError, TypeError, KeyError)):
        return _reply({'code': 'BAD_PROTECTION_REQUEST'}, 400)
    if isinstance(err, PermissionError):
        return _reply({'code': 'PROTECTION_DENIED'}, 403)
    if isinstance(err, FileNotFoundError):
        return _reply({'code': 'FILE_MISSING'}, 404)
    return _reply({'code': 'PROTECTION_UNAVAILABLE'}, 503)


class FileProtectionStatus(APIView):
    authentication_classes = (TokenAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)

    def get(self, request):
        try:
            if set(request.query_params) != {'repo_id', 'path'}:
                raise ValueError()
            repo_id = _uuid(request.query_params['repo_id'])
            path = _path(request.query_params['path'])
            if not Authority(request.user.username).effective(repo_id, path, 'file').can_read:
                raise PermissionError()
            file_id, _ = _regular_file(repo_id, path)
            data = read_batch(repo_id, [path])
            return _reply({'protected': path in data, 'file_id': file_id,
                           'protection_supported': selected(repo_id)})
        except Exception as err:
            return _failure(err)

    def post(self, request):
        try:
            if not isinstance(request.data, dict) or set(request.data) != {'repo_id', 'paths'}:
                raise ValueError()
            repo_id = _uuid(request.data['repo_id'])
            paths = request.data['paths']
            if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_BATCH:
                raise ValueError()
            normalized = [_path(p) for p in paths]
            authority = Authority(request.user.username)
            for path in normalized:
                if not authority.effective(repo_id, path, 'file').can_read:
                    raise PermissionError()
                _regular_file(repo_id, path)
            protected = read_batch(repo_id, normalized)
            return _reply({'protection_supported': selected(repo_id), 'items': [
                {'path': path, 'protected': path in protected} for path in normalized]})
        except Exception as err:
            return _failure(err)


class FileProtectionSubtree(APIView):
    """Read-only view of the protected files a directory mutation would touch.

    Native publication refuses the whole commit, so a rename/delete of an
    ancestor fails with a generic fileserver error. This endpoint lets the
    caller name the actual blocker instead of guessing.
    """

    authentication_classes = (TokenAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)

    def get(self, request):
        try:
            if set(request.query_params) != {'repo_id', 'path'}:
                raise ValueError()
            repo_id = _uuid(request.query_params['repo_id'])
            path = canonical_path(request.query_params['path'])
            authority = Authority(request.user.username)
            if not authority.effective(repo_id, path, 'dir').can_read:
                raise PermissionError()
            items = [target for target, kind in read_subtree(repo_id, path)
                     if authority.effective(repo_id, target, kind).can_read]
            return _reply({'protection_supported': selected(repo_id),
                           'protected': bool(items), 'items': items})
        except Exception as err:
            return _failure(err)


class FileProtect(APIView):
    v2 = False
    authentication_classes = (TokenAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)

    def post(self, request):
        try:
            return _state_change(request.user, request.data, True, v2=self.v2)
        except Exception as err:
            return _failure(err)


class FileUnprotect(APIView):
    v2 = False
    authentication_classes = (TokenAuthentication, SessionAuthentication)
    permission_classes = (IsAuthenticated,)

    def post(self, request):
        try:
            return _state_change(request.user, request.data, False, v2=self.v2)
        except Exception as err:
            return _failure(err)

class ObjectProtectionStatus(FileProtectionStatus):
    def _status(self, request, batch):
        body = request.data if batch else request.query_params
        key = 'paths' if batch else 'path'
        if set(body) != {'repo_id', 'entry_type', key}:
            raise ValueError("invalid protection request")
        repo_id, kind = _uuid(body['repo_id']), body['entry_type']
        paths = body[key] if batch else [body[key]]
        if kind not in ('file', 'dir') or not isinstance(paths, list) or not 1 <= len(paths) <= MAX_BATCH:
            raise ValueError("invalid protection batch")
        authority = Authority(request.user.username)
        versions = {}
        repo = seafile_api.get_repo(repo_id)
        for path in paths:
            if kind == 'dir':
                canonical_path(path)
            else:
                _path(path)
            if not authority.effective(repo_id, path, kind).can_read:
                raise PermissionError()
            versions[path], _ = _object_version(repo_id, path, kind, allow_virtual=True, repo=repo)
        supported, scopes = view_scopes(repo_id, repo, paths)
        items = []
        for path in paths:
            direct, inherited = scopes[path]
            items.append({'path': path, 'entry_type': kind, 'object_id': versions[path],
                          'protected': bool(direct or inherited), 'direct': bool(direct),
                          'inherited': bool(inherited), 'native_repo': not repo.is_virtual})
        if batch:
            return _reply({'protection_supported': supported, 'items': items})
        return _reply(dict(items[0], protection_supported=supported))

    def get(self, request):
        try:
            return self._status(request, False)
        except Exception as err:
            return _failure(err)

    def post(self, request):
        try:
            return self._status(request, True)
        except Exception as err:
            return _failure(err)
