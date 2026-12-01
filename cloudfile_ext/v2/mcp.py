"""Authenticated stateless MCP entry point for the synchronous Seahub application."""
import json
import os
import subprocess
import sys
import re
from functools import wraps
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from asgiref.sync import async_to_sync, sync_to_async
from django.http import HttpRequest, HttpResponse, QueryDict
from rest_framework.request import Request
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.views import APIView

from seahub.api2.authentication import TokenAuthentication
from seahub.api2.throttling import UserRateThrottle
from seahub.api2.views import FileView
from seahub.utils import get_service_url, get_fileserver_root, get_inner_fileserver_root
from .acl_http import DirectoryEntries
from .file_protection import ObjectProtectionStatus
from .search.http import SearchQuery


class BearerAuthentication(TokenAuthentication):
    def authenticate_header(self, request):
        return 'Bearer'


class HubFiles:
    def __init__(self, request):
        self.request = request

    def api(self, endpoint, **params):
        """Invoke the same authorized read handlers as the REST routes, in process."""
        from cloudfile_mcp.files import API
        views = {
            API + 'search/': SearchQuery,
            API + 'authorization/v1/directory-entries/': DirectoryEntries,
            API + 'protection/v2/status/': ObjectProtectionStatus,
        }
        view_type = views.get(endpoint)
        route = {}
        if view_type is None:
            match = re.fullmatch(r'/api2/repos/([a-f0-9-]{36})/file/', endpoint)
            if not match:
                raise ValueError('Unsupported Hub operation')
            view_type, route = FileView, {'repo_id': match[1]}

        inner = HttpRequest()
        inner.method = 'GET'
        inner.META = self.request.META.copy()
        inner.GET = QueryDict(mutable=True)
        inner.GET.update({key: str(value) for key, value in params.items()})
        request = Request(inner)
        request.user = self.request.user
        request.accepted_renderer = self.request.accepted_renderer
        request.accepted_media_type = 'application/json'
        view = view_type()
        view.setup(request, **route)
        response = view.get(request, **route)
        if response.status_code != 200:
            raise ValueError(f'CloudFile HTTP {response.status_code}')
        data = response.data if hasattr(response, 'data') else json.loads(response.content)
        return data, response.headers

    @staticmethod
    def download(ticket):
        from cloudfile_mcp.files import MAX_BYTES
        import requests

        prefix = get_fileserver_root().rstrip('/') + '/files/'
        if not isinstance(ticket, str) or not ticket.startswith(prefix):
            raise ValueError('Unexpected file service URL')
        url = get_inner_fileserver_root().rstrip('/') + '/files/' + ticket[len(prefix):]
        try:
            with requests.Session() as client:
                client.trust_env = False
                with client.get(url, stream=True, timeout=(3, 15), allow_redirects=False) as reply:
                    if reply.status_code != 200:
                        raise ValueError(f'CloudFile HTTP {reply.status_code}')
                    data = bytearray()
                    for chunk in reply.iter_content(65536):
                        if len(data) + len(chunk) > MAX_BYTES:
                            raise ValueError('CloudFile response exceeds 4 MiB')
                        data.extend(chunk)
                    return bytes(data)
        except requests.RequestException:
            raise ValueError('CloudFile file service unavailable') from None


def extract_content(path, raw):
    from cloudfile_mcp.content import extract

    suffix = PurePosixPath(path).suffix.lower()
    if suffix not in ('.eml', '.msg'):
        return extract(path, raw)
    # Pass bytes on stdin; the child receives neither credentials nor the file path.
    result = subprocess.run(
        [sys.executable, '-m', 'cloudfile_mcp.mail_worker', suffix],
        input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={'PYTHONPATH': os.pathsep.join(sys.path), 'LD_LIBRARY_PATH': os.getenv('LD_LIBRARY_PATH', '')},
        timeout=6, check=True)
    return json.loads(result.stdout)


def django_tool(fn):
    @wraps(fn)
    async def call(*args, **kwargs):
        # ORM and native calls stay on the thread handling the authenticated request.
        return await sync_to_async(fn, thread_sensitive=True)(*args, **kwargs)
    return call


async def dispatch(tools, headers, body):
    import httpx
    from mcp.server.fastmcp import FastMCP

    # The SDK owns negotiation, JSON-RPC validation, tool schemas and serialization.
    # Each WSGI request has a separate stateless transport and user-bound tool set.
    server = FastMCP('CloudFile Files', stateless_http=True, json_response=True)
    for fn in tools:
        server.tool()(django_tool(fn))
    app = server.streamable_http_app()
    async with server.session_manager.run(), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1:8000') as client:
        return await client.post('/mcp', headers=headers, content=body)


class FileMCP(APIView):
    authentication_classes = (BearerAuthentication,)
    permission_classes = (IsAuthenticated,)
    throttle_classes = (UserRateThrottle,)
    renderer_classes = (JSONRenderer,)

    def post(self, request):
        base = get_service_url().rstrip('/')
        origin = request.headers.get('Origin')
        parsed = urlsplit(base)
        if origin is not None and origin != f'{parsed.scheme}://{parsed.netloc}':
            return HttpResponse(status=403)
        # Read at most one extra byte, including with chunked request bodies.
        body = request.read(65537)
        if len(body) > 65536:
            return HttpResponse(status=413)
        try:
            from cloudfile_mcp.files import Files
            hub = HubFiles(request)
            tools = Files(lambda: base, hub.api, hub.download, extract_content).tools()
            forwarded = {k: request.headers[k] for k in
                         ('Accept', 'Content-Type', 'MCP-Protocol-Version', 'Mcp-Session-Id')
                         if k in request.headers}
            result = async_to_sync(dispatch)(tools, forwarded, body)
        except ImportError:
            return HttpResponse('Install the CloudFile MCP optional dependencies', status=503)
        return HttpResponse(result.content, status=result.status_code,
                            content_type=result.headers.get('content-type', 'application/json'),
                            headers={'Cache-Control': 'no-store'})
