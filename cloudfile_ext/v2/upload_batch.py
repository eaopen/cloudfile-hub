"""Bounded upload metadata reads against one immutable directory snapshot."""
import posixpath
import stat

from .acl_policy import canonical_path
from .acl_runtime import ACLUnavailable

WINDOW = 4096


def match_uploads(authority, repo_id, parent, names, prepare):
    canonical_path(parent)
    if not isinstance(names, list) or not 1 <= len(names) <= 100:
        raise ValueError('invalid upload batch')
    paths = {}
    for name in names:
        if (not isinstance(name, str) or not name or '/' in name or '\\' in name
                or len(name.encode('utf-8')) > 255 or name in paths):
            raise ValueError('invalid upload name')
        paths[name] = canonical_path(posixpath.join(parent, name))

    access = authority.effective(repo_id, parent, 'dir')
    if not access.can_write or not access.can_read:
        raise PermissionError()
    api = authority.api
    directory_id = api.get_dir_id_by_path(repo_id, parent)
    if not directory_id:
        raise FileNotFoundError()

    # Only materialize requested names. Do not enrich the entire directory
    # with users, thumbnails, favorites, metadata or per-child ACL decisions.
    matches = {}
    start = 0
    while True:
        entries = api.list_dir_by_dir_id(repo_id, directory_id, start, WINDOW)
        if entries is None or len(entries) > WINDOW:
            raise ACLUnavailable('invalid directory result')
        for entry in entries:
            name = entry.obj_name
            if name not in paths:
                continue
            kind = 'dir' if stat.S_ISDIR(entry.mode) else 'file'
            if not authority.effective(repo_id, paths[name], kind).can_read:
                raise PermissionError()
            matches[name] = entry
        if len(entries) < WINDOW or len(matches) == len(paths):
            break
        start += WINDOW

    items = []
    for name, path in paths.items():
        entry = matches.get(name)
        item = {'name': name, 'exists': entry is not None}
        if prepare:
            offset = api.get_upload_tmp_file_offset(repo_id, path)
            if type(offset) is not int or offset < 0:
                raise ACLUnavailable('unknown upload offset')
            item['uploadedBytes'] = offset
        elif entry is not None and stat.S_ISREG(entry.mode):
            item.update(id=entry.obj_id, size=entry.size)
        items.append(item)
    return items
