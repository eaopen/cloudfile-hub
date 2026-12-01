"""Read-only integration check against an authorized text/mail fixture and a denied user."""
import asyncio
import json
import os

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

API = '/api/v2.1/cloudfile/'


async def check_user(url, token, repo_id, path, denied):
    parent, _, name = path.rpartition('/')
    directory = dict(repo_id=repo_id, path=parent or '/')
    file = dict(repo_id=repo_id, path=path)
    cases = [
        ('list_directory', directory, 'authorization/v1/directory-entries/', directory),
        ('search_files', dict(directory, query=name), 'search/', dict(directory, q=name, limit=20)),
        ('get_status', file, 'protection/v2/status/', dict(file, entry_type='file')),
    ]
    async with httpx.AsyncClient(headers={'Authorization': 'Bearer ' + token}, timeout=30) as client:
        async with streamable_http_client(url + '/mcp', http_client=client) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                expected = {'list_directory', 'search_files', 'get_status', 'read_version'}
                assert {tool.name for tool in (await session.list_tools()).tools} == expected
                version = '0' * 40
                for tool, arguments, endpoint, params in cases:
                    rest = await client.get(url + API + endpoint, params=params)
                    result = await session.call_tool(tool, arguments)
                    if denied:
                        assert rest.status_code == 403 and result.isError, tool
                        assert '403' in result.content[0].text, tool
                        continue
                    rest.raise_for_status()
                    assert not result.isError, tool
                    source, actual = rest.json(), json.loads(result.content[0].text)
                    # Signed search cursors may use distinct issuance times.
                    assert all(actual[k] == v for k, v in source.items() if k != 'next_cursor'), tool
                    if tool == 'get_status':
                        version = actual['object_id']
                result = await session.call_tool('read_version', dict(file, object_id=version))
                assert result.isError == denied
                if denied:
                    assert '403' in result.content[0].text
                else:
                    assert json.loads(result.content[0].text)['object_id'] == version
                    result = await session.call_tool('read_version', dict(file, object_id='0' * 40))
                    assert result.isError and 'VERSION_CHANGED' in result.content[0].text


async def main():
    base = os.environ['CLOUDFILE_URL'].rstrip('/')
    repo, path = os.environ['CLOUDFILE_TEST_REPO'], os.environ['CLOUDFILE_TEST_PATH']
    async with httpx.AsyncClient() as client:
        assert (await client.post(base + '/mcp', json={})).status_code == 401
    await check_user(base, os.environ['CLOUDFILE_USER_TOKEN'], repo, path, False)
    await check_user(base, os.environ['CLOUDFILE_DENIED_TOKEN'], repo, path, True)
    print('CloudFile MCP and REST parity passed for both identities.')


if __name__ == '__main__':
    asyncio.run(main())
