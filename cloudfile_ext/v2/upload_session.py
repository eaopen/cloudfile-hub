# -*- coding: utf-8 -*-
"""Prepare path-bound uploads and check receipts without issuing a second ticket."""
from .upload_batch import match_uploads
from .acl_http import AuthenticatedACL, failure, response
from .acl_runtime import ACLUnavailable, Authority
from .native_gate import _canonical as canonical_dir


def _upload_url(api, repo_id, parent_dir, username):
    from seahub.utils import gen_file_upload_url
    mint = getattr(api, 'get_scoped_upload_token', None)
    if mint is None:
        # Never substitute a broader, unbound ticket.
        raise ACLUnavailable('scoped upload ticket unavailable')
    token = mint(repo_id, parent_dir, username)
    if not token:
        raise ACLUnavailable('upload ticket refused')

    return gen_file_upload_url(token, 'upload-api')


class UploadBatch(AuthenticatedACL):
    def post(self, request, repo_id):
        try:
            data = request.data
            if (not isinstance(data, dict) or set(data) != {'action', 'parent_dir', 'names'}
                    or data['action'] not in ('prepare', 'verify')):
                raise ValueError()
            parent = data['parent_dir']
            prepare = data['action'] == 'prepare'
            username = request.user.username
            authority = Authority(username)
            items = match_uploads(authority, repo_id, parent, data['names'], prepare)
            result = {'parent_dir': parent, 'items': items}
            if prepare:
                result['upload_url'] = _upload_url(authority.api, repo_id, parent, username)
            return response(result)
        except FileNotFoundError:
            return response({'code': 'DIRECTORY_CHANGED'}, 409)
        except Exception as error:
            return failure(error)


class UploadSession(AuthenticatedACL):
    def post(self, request, repo_id):
        try:
            parent_dir = canonical_dir(request.data.get('parent_dir') or '/')
            authority = Authority(request.user.username)
            decision = authority.effective(repo_id, parent_dir, 'dir')
            if not decision.can_write:
                raise PermissionError('write permission required')

            api = authority.api
            if parent_dir != '/' and not api.get_dir_id_by_path(repo_id, parent_dir):
                raise ValueError('missing target directory')

            return response({
                'upload_url': _upload_url(api, repo_id, parent_dir, request.user.username),
                'parent_dir': parent_dir,
            })
        except Exception as error:
            return failure(error)
