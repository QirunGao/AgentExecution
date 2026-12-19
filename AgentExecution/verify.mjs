import net from 'node:net';
import jsQR from 'jsqr';
import assert from 'node:assert/strict';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';

const exe = resolve(process.argv[2] || 'bin/Debug/net10.0-windows/win-x64/publish/AgentExecution.exe');
const bridgeExe = resolve(process.argv[3] || '../AgentExecution.Bridge/bin/Debug/net10.0-windows/win-x64/AgentExecution.Bridge.exe');
const home = mkdtempSync(join(tmpdir(), 'agentexecution-'));
const options = { windowsHide: true, env: { ...process.env, AGENTEXECUTION_TEST_DIR: home } };
const processes = new Set();
const bundledDir = join(dirname(exe), 'PowerShell');
const bundledPwsh = join(bundledDir, 'pwsh.exe');

const pipeName = '\\\\.\\pipe\\AgentExecution.Test.' +
    createHash('sha256').update(home.toUpperCase()).digest('hex').toUpperCase();

function frame(json) {
    const bytes = Buffer.from(json);
    const header = Buffer.alloc(4);
    header.writeUInt32LE(bytes.length);
    return Buffer.concat([header, bytes]);
}

async function checkResponseMismatch(bridge, dropRun = false) {
    let count = 0;
    const server = net.createServer(socket => {
        count++;
        let data = Buffer.alloc(0);
        socket.on('data', chunk => {
            data = Buffer.concat([data, chunk]);
            if (data.length < 4 || data.length < 4 + data.readUInt32LE()) return;
            const request = JSON.parse(data.subarray(4));
            if (dropRun) {
                assert.equal(request.method, 'host_run');
                socket.end();
                return;
            }
            assert.equal(request.method, 'host_status');
            const reply = { v: 1, id: randomUUID(), result: { ok: true } };
            socket.write(frame(JSON.stringify(reply)));
        });
    });
    server.listen(pipeName);
    await once(server, 'listening');
    try {
        if (dropRun)
            assert.equal((await bridge('host_run', { command: '$PID' })).code, 'RESULT_UNKNOWN');
        else
            assert.equal((await bridge('host_status')).code, 'SERVICE_UNAVAILABLE');
        assert.equal(count, 1);
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
}

async function checkIdle() {
    const socket = net.connect(pipeName);
    socket.setTimeout(20000, () => socket.destroy(new Error('idle connection stayed open')));
    await once(socket, 'connect');
    const started = Date.now();
    socket.resume();
    try {
        await once(socket, 'close');
    } catch (error) {
        if (!['ECONNRESET', 'EPIPE'].includes(error.code)) throw error;
    } finally {
        socket.destroy();
    }
    assert(Date.now() - started >= 14000);
}

async function checkWire() {
    const id = randomUUID();
    const request = { v: 1, id, method: 'host_status', params: {} };
    async function exchange(bytes, expectClose = false) {
        let sent = false;
        let data = Buffer.alloc(0);
        const socket = net.connect(pipeName);
        socket.setTimeout(8000, () => socket.destroy(new Error('wire test timed out')));
        try {
            await once(socket, 'connect');
            socket.write(bytes);
            sent = true;
            for await (const chunk of socket) {
                data = Buffer.concat([data, chunk]);
                if (data.length >= 4 && data.length >= data.readUInt32LE() + 4)
                    return JSON.parse(data.subarray(4));
            }
            assert.equal(data.length, 0);
        } catch (error) {
            if (!expectClose || !sent || data.length || !['ECONNRESET', 'EPIPE'].includes(error.code)) throw error;
        } finally {
            socket.destroy();
        }
    }
    const upper = await exchange(frame(JSON.stringify({ ...request, id: id.toUpperCase() })));
    assert.equal(upper.id, id);
    assert(upper.result.ok);
    const disabled = await exchange(frame(JSON.stringify({ ...request, method: 'host_run_admin',
        params: { command: '$PID', otp: '000000' } })));
    assert.equal(disabled.result.code, 'UNKNOWN_METHOD');
    for (const params of [{}, { command: '$PID' }]) {
        const unknown = await exchange(frame(JSON.stringify({ ...request, method: 'unknown', params })));
        assert.equal(unknown.result.code, 'UNKNOWN_METHOD');
    }
    const version = await exchange(frame(JSON.stringify({ ...request, v: 2 })));
    assert.deepEqual(version, { v: 1, id, result: { ok: false, code: 'UNSUPPORTED_VERSION' } });
    const injected = await exchange(frame(JSON.stringify({ ...request, authorized: true })));
    assert.equal(injected.result.code, 'INVALID_ARGUMENT');
    const extra = await exchange(frame(JSON.stringify({ ...request, params: { x: null } })));
    assert.equal(extra.result.code, 'INVALID_ARGUMENT');
    for (const bad of [Buffer.alloc(4), Buffer.from([1, 0, 16, 0]), frame('{'),
        frame('{"v":1,' + JSON.stringify(request).slice(1)), Buffer.from([1])]) {
        assert.equal(await exchange(bad, true), undefined);
    }
    assert.equal((await exchange(frame(JSON.stringify(request)))).result.ok, true);
}

function start(mode, serverExe = exe, env = options.env) {
    const program = mode === 'bridge' ? bridgeExe : serverExe;
    const args = mode === 'bridge' ? ['--home', home] : [mode, '--home', home];
    const child = spawn(program, args, { ...options, env, stdio: ['pipe', 'pipe', 'inherit'] });
    processes.add(child);
    child.once('exit', () => processes.delete(child));
    return child;
}

async function stop(child) {
    if (child.exitCode !== null) return;
    const exited = once(child, 'exit');
    child.kill();
    await exited;
}

async function connect(admin = false) {
    const child = start('bridge');
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let id = 0;
    async function rpc(method, params) {
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) + '\n');
        for (;;) {
            const line = await lines.next();
            assert(!line.done, 'unexpected MCP EOF');
            const response = JSON.parse(line.value);
            if (response.id !== id) continue;
            assert.equal(response.error, undefined);
            return response.result;
        }
    }
    await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {},
        clientInfo: { name: 'check', version: '1' } });
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    const list = await rpc('tools/list', {});
    assert.deepEqual(list.tools.map(t => t.name).sort(),
        ['host_auth', 'host_release', 'host_run', ...(admin ? ['host_run_admin'] : []), 'host_status']);
    const call = async (name, args = {}) => {
        const result = await rpc('tools/call', { name, arguments: args });
        const body = JSON.parse(result.content[0].text);
        assert.deepEqual(result.structuredContent, body);
        assert.equal(result.isError ?? false, !body.ok);
        return body;
    };
    call.close = () => stop(child);
    return call;
}

function totp(seed, step) {
    const bits = [...seed].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c)
        .toString(2).padStart(5, '0')).join('');
    const key = Buffer.from(bits.match(/.{8}/g).map(s => parseInt(s, 2)));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const hash = createHmac('sha1', key).update(counter).digest();
    return String((hash.readUInt32BE(hash.at(-1) & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

function decodeQr(rows) {
    const width = rows[0].length;
    const scale = 4;
    const size = width * scale;
    const pixels = new Uint8ClampedArray(size * size * 4);
    for (let y = 0; y < size; y++) {
        const row = rows[Math.floor(y / (2 * scale))];
        const white = Math.floor(y / scale) % 2 ? '█▄' : '█▀';
        for (let x = 0; x < size; x++) {
            const offset = (y * size + x) * 4;
            if (white.includes(row[Math.floor(x / scale)])) pixels.fill(255, offset, offset + 3);
            pixels[offset + 3] = 255;
        }
    }
    const decoded = jsQR(pixels, size, size);
    assert(decoded, 'Could not scan enrollment QR code');
    return new URL(decoded.data);
}

async function enroll(mode) {
    const child = start(mode);
    const exited = once(child, 'exit');
    const rows = [];
    for await (const line of createInterface({ input: child.stdout })) {
        if (!line) continue;
        assert.match(line, /^[ █▀▄]+$/);
        rows.push(line);
        if (rows.length === Math.ceil(rows[0].length / 2)) {
            const uri = decodeQr(rows);
            assert.equal(uri.protocol, 'otpauth:');
            assert.equal(uri.hostname, 'totp');
            assert.equal(uri.searchParams.get('issuer'), 'AgentExecution');
            assert(decodeURIComponent(uri.pathname).endsWith(mode === 'init' ? ' Standard' : ' Admin'));
            const seed = uri.searchParams.get('secret');
            assert.match(seed, /^[A-Z2-7]{32}$/);
            const untilNextStep = 30000 - Date.now() % 30000;
            if (untilNextStep < 2000) await delay(untilNextStep + 50);
            const step = Math.floor(Date.now() / 30000);
            const code = totp(seed, step - 1);
            child.stdin.end(code + '\n');
            assert.equal((await exited)[0], 0);
            return { seed, code };
        }
    }
    assert.fail('Missing enrollment QR code');
}

try {
    let a = await connect();
    assert.equal((await a('host_status')).code, 'SERVICE_UNAVAILABLE');
    await checkResponseMismatch(a);
    await checkResponseMismatch(a, true);
    assert.equal(spawnSync(exe, ['serve', '--home', home], { ...options, timeout: 5000 }).status, 1);
    for (const input of ['', 'invalid\n']) {
        const rejected = spawnSync(exe, ['init', '--home', home], { ...options, input, timeout: 5000 });
        assert.equal(rejected.status, 1);
        assert.equal(existsSync(join(home, 'test-auth.bin')), false);
    }
    const pairing = join(home, 'test-auth.bin');
    writeFileSync(join(home, 'test-auth.db'), 'legacy');
    const { seed, code } = await enroll('init');
    const enrolled = readFileSync(pairing);
    assert(enrolled.length > 40);
    assert.equal(readFileSync(join(home, 'test-auth.db'), 'utf8'), 'legacy');
    assert.equal(existsSync(join(home, 'auth.bin')), false);
    const duplicate = spawnSync(exe, ['init', '--home', home], { ...options, encoding: 'utf8' });
    assert.equal(duplicate.status, 1);
    assert.equal(duplicate.stdout, '');
    assert.match(duplicate.stderr, /Already initialized/);
    const noPath = Object.fromEntries(Object.entries(options.env).filter(([key]) => key.toUpperCase() !== 'PATH'));
    const withoutBundle = join(home, 'server-without-powershell');
    cpSync(dirname(exe), withoutBundle, { recursive: true, filter: path => path !== bundledDir });
    const incompleteExe = join(withoutBundle, basename(exe));
    const withPwshOnPath = { ...noPath, PATH: bundledDir };
    const emptyPath = { ...noPath, PATH: '' };
    let service = start('serve', incompleteExe, withPwshOnPath);
    assert.equal((await a('host_status')).ok, true);
    await Promise.all([checkWire(), checkIdle()]);
    assert.equal((await a('host_status')).authorized, false);
    assert.equal(spawnSync(exe, ['serve', '--home', home], { ...options, timeout: 5000 }).status, 1);
    for (let i = 0; i < 10; i++) {
        const probe = execFileSync(exe, ['status', '--home', home], options);
        assert.deepEqual(JSON.parse(probe), { ok: true, authorized: false, remaining_seconds: 0 });
    }
    assert.equal((await a('host_auth', { otp: '12' })).code, 'INVALID_ARGUMENT');
    const transient = await connect();
    assert.equal((await transient('host_auth', { otp: code })).code, 'AUTH_FAILED');
    const transientStep = Math.floor(Date.now() / 30000);
    assert.equal((await transient('host_auth', { otp: totp(seed, transientStep) })).authorized, true);
    assert.equal((await transient('host_run', { command: '$PID' })).code, 'START_FAILED');
    assert.equal((await transient('host_status')).authorized, true);
    await transient.close();
    assert.notDeepEqual(readFileSync(pairing), enrolled);
    await stop(service);
    service = start('serve', incompleteExe, withPwshOnPath);
    const replacement = await connect();
    assert.equal((await replacement('host_auth', { otp: totp(seed, transientStep) })).code, 'AUTH_FAILED');
    assert.equal((await replacement('host_run', { command: '$PID' })).code, 'AUTH_REQUIRED');
    await replacement.close();
    await stop(service);
    assert.equal((await a('host_status')).code, 'SERVICE_UNAVAILABLE');
    await a.close();
    const { seed: adminSeed } = await enroll('init-admin');
    assert.notEqual(adminSeed, seed);
    assert(existsSync(join(home, 'test-admin-auth.bin')));
    let adminService = start('serve-admin', incompleteExe, withPwshOnPath);
    service = start('serve', exe, emptyPath);
    a = await connect(true);
    const b = await connect(true);
    assert.equal((await a('host_status')).authorized, false);
    await delay(Math.max(0, (transientStep + 1) * 30000 - Date.now() + 50));
    const otp = totp(seed, Math.floor(Date.now() / 30000));
    const replies = await Promise.all([a, b].map(call => call('host_auth', { otp })));
    assert.equal(replies.filter(r => r.authorized).length, 1);
    const [active, other] = replies[0].authorized ? [a, b] : [b, a];
    const run = (call, command = '$PID') => call('host_run', { command });
    assert.equal((await run(other)).code, 'AUTH_REQUIRED');
    const privileges = await run(active, '& "$env:SystemRoot\\System32\\whoami.exe" /priv /fo csv /nh');
    assert.equal(privileges.exit_code, 0, JSON.stringify(privileges));
    assert.match(privileges.stdout, /SeChangeNotifyPrivilege/);
    assert.doesNotMatch(privileges.stdout, /SeImpersonatePrivilege|SeShutdownPrivilege|SeTimeZonePrivilege/);
    const adminStep = Math.floor(Date.now() / 30000);
    const failed = { command: '$PID', otp: totp(adminSeed, adminStep) };
    assert.equal((await active('host_run_admin', failed)).code, 'START_FAILED');
    assert.equal((await active('host_run_admin', failed)).code, 'AUTH_FAILED');
    await stop(adminService);
    adminService = start('serve-admin', exe, emptyPath);
    const marker = join(home, 'admin.txt');
    await delay(Math.max(0, (adminStep + 1) * 30000 - Date.now() + 50));
    const elevated = { command: "Add-Content -LiteralPath (Join-Path $env:AGENTEXECUTION_TEST_DIR 'admin.txt') -Value 'once'; [Environment]::ProcessPath",
        otp: totp(adminSeed, Math.floor(Date.now() / 30000)) };
    assert.equal((await other('host_run_admin', elevated)).code, 'AUTH_REQUIRED');
    assert.equal((await active('host_run_admin', { ...elevated, command: ' ' })).code, 'INVALID_ARGUMENT');
    assert.equal(existsSync(marker), false);
    assert.equal((await active('host_run_admin', elevated)).stdout.trim().toLowerCase(), bundledPwsh.toLowerCase());
    assert.equal((await active('host_run_admin', elevated)).code, 'AUTH_FAILED');
    assert.equal(readFileSync(marker, 'utf8').trim(), 'once');
    await stop(adminService);
    assert.equal((await active('host_run_admin', elevated)).code, 'SERVICE_UNAVAILABLE');
    assert.equal((await active('host_status')).authorized, true);
    const first = await run(active);
    const second = await run(active);
    assert.match(first.stdout.trim(), /^\d+$/);
    assert.match(second.stdout.trim(), /^\d+$/);
    assert.notEqual(first.stdout, second.stdout);
    const tree = await run(active, `
        $childScript = {
            $grandchild = Start-Process ([Environment]::ProcessPath) -ArgumentList '-NoProfile -Command Start-Sleep 60' -NoNewWindow -PassThru
            [IO.File]::WriteAllText((Join-Path $env:AGENTEXECUTION_TEST_DIR 'grandchild.pid'), $grandchild.Id)
            Start-Sleep 60
        }
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript.ToString()))
        $child = Start-Process ([Environment]::ProcessPath) -ArgumentList "-NoProfile -EncodedCommand $encoded" -NoNewWindow -PassThru
        $path = Join-Path $env:AGENTEXECUTION_TEST_DIR 'grandchild.pid'
        while (!(Test-Path $path) -or !(Get-Content $path)) { Start-Sleep -Milliseconds 50 }
        $child.Id
        Get-Content $path
    `);
    assert.equal(tree.exit_code, 0, JSON.stringify(tree));
    const descendants = tree.stdout.trim().split(/\s+/).map(Number);
    assert.equal(descendants.length, 2);
    for (const pid of descendants) {
        assert(pid > 0);
        assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
    }
    assert.equal((await run(active, '[Environment]::ProcessPath')).stdout.trim().toLowerCase(), bundledPwsh.toLowerCase());
    assert.equal((await run(active, "[Environment]::GetCommandLineArgs() -contains '-NoProfile'")).stdout.trim(), 'True');
    assert.deepEqual(await run(active, `[Console]::Write('测试🙂"成功"'); [Console]::Error.Write('错误🙂'); exit 2`),
        { ok: true, exit_code: 2, stdout: '测试🙂"成功"', stderr: '错误🙂', truncated: false });
    const large = await run(active, "[Console]::Write('甲' * 100000); [Console]::Error.Write('乙' * 100000)");
    assert.equal(large.truncated, true);
    assert.equal(large.stdout.length, 81920);
    assert.equal(large.stderr.length, 81920);
    assert.equal((await run(active, ' ')).code, 'INVALID_ARGUMENT');
    assert.equal((await other('host_status')).authorized, false);
    assert.equal((await active('host_auth', { otp })).code, 'ALREADY_AUTHORIZED');
    if (process.env.VERIFY_EXPIRY === '1') {
        const initial = await active('host_status');
        assert(initial.remaining_seconds > 5 && initial.remaining_seconds <= 300);
        await delay((initial.remaining_seconds - 5) * 1000);
        const nearEnd = await active('host_status');
        assert(nearEnd.authorized && nearEnd.remaining_seconds <= 6);
        assert.equal((await run(active, 'Start-Sleep -Seconds 7; exit 3')).exit_code, 3);
        assert.equal((await run(active)).code, 'AUTH_REQUIRED');
        assert.deepEqual(await active('host_status'), { ok: true, authorized: false, remaining_seconds: 0 });
        console.log('PASS: natural 300-second expiry without renewal');
    } else {
        const slow = "Set-Content -LiteralPath (Join-Path $env:AGENTEXECUTION_TEST_DIR 'slow.pid') -Value $PID; Start-Sleep -Seconds 60";
        assert.equal((await run(active, slow)).code, 'TIMED_OUT');
        const pid = Number(readFileSync(join(home, 'slow.pid'), 'utf8').trim());
        assert(pid > 0);
        assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
        assert.equal((await run(active)).exit_code, 0);
    }
    assert.equal((await active('host_release')).authorized, false);
    assert.equal((await run(active)).code, 'AUTH_REQUIRED');
    assert.equal((await active('host_release')).remaining_seconds, 0);
    assert.equal((await other('host_auth', { otp: '１２３４５６' })).code, 'INVALID_ARGUMENT');
    await other.close();
    const fresh = await connect(true);
    assert.equal((await fresh('host_status')).authorized, false);
    await stop(service);
    assert.equal((await active('host_status')).code, 'SERVICE_UNAVAILABLE');
    service = start('serve');
    assert.deepEqual(await active('host_status'), { ok: true, authorized: false, remaining_seconds: 0 });
    assert.deepEqual(await active('host_auth', { otp }), { ok: false, code: 'AUTH_FAILED' });
    for (let i = 0; i < 3; i++) await active('host_auth', { otp });
    const c = await connect(true);
    assert.equal((await c('host_auth', { otp })).code, 'RATE_LIMITED');
    await stop(service);
    service = start('serve');
    const afterRestart = await connect(true);
    assert.equal((await afterRestart('host_auth', { otp })).code, 'RATE_LIMITED');
    await stop(service);

    const damaged = Buffer.from('broken');
    writeFileSync(pairing, damaged);
    assert.equal(spawnSync(exe, ['serve', '--home', home], { ...options, timeout: 5000 }).status, 1);
    assert.equal(spawnSync(exe, ['init', '--home', home], { ...options, input: '', timeout: 5000 }).status, 1);
    assert.deepEqual(readFileSync(pairing), damaged);
    console.log('PASS: binary enrollment, replay and cooldown across restart, damaged file rejection');
    console.log('PASS: idle disconnect and reconnect, restricted privileges, job cleanup, single-use admin execution, offline registration, response loss, framing, MCP tools, pwsh runs, concurrent redemption, connection isolation, release, restart, throttling');
} finally {
    await Promise.all([...processes].map(stop));
    rmSync(home, { recursive: true, maxRetries: 3 });
}
