const EXPECTED = new Uint8Array([0x44, 0x4f, 0x00, 0xff, 0x7f]);
const ATTEMPT_TIMEOUT_MS = 90000;
export function buildProbeEndpoint(address, port) {
    const parts = address.split('.');
    if (/[^0-9.]/.test(address) || parts.length !== 4 || parts.some(part =>
        !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255)) {
        throw new Error('Enter a canonical private or shared IPv4 address');
    }

    const [a, b] = parts.map(Number);

    if (!(
        a === 10 ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 100 && b >= 64 && b <= 127)
    )) {
        throw new Error('Only RFC 1918 private or RFC 6598 shared IPv4 addresses are allowed');
    }

    if (/[^0-9]/.test(port) || !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
        throw new Error('Enter an explicit port from 1 to 65535 without leading zeros');
    }

    return `ws://${address}:${port}/`;
}

export function exactEcho(data) {
    if (!(data instanceof ArrayBuffer)) return false;
    const bytes = new Uint8Array(data);
    return bytes.length === EXPECTED.length && EXPECTED.every((value, i) => bytes[i] === value);
}

export async function checkGpu(gpu, secure, log) {
    log(`WebGPU available: ${Boolean(gpu)}`);
    if (!secure || !gpu) {
        log('FAIL: secure context or WebGPU unavailable');
        return false;
    }
    let device;
    try {
        const adapter = await gpu.requestAdapter();
        if (!adapter) throw new Error('No WebGPU adapter');
        log('WebGPU adapter acquired');
        device = await adapter.requestDevice();
        log('PASS: WebGPU device created');
        return true;
    } catch (error) {
        log(`FAIL: WebGPU check: ${error instanceof Error ? error.message : String(error)}`);
        return false;
    } finally {
        device?.destroy();
    }
}

export async function checkPermission(permissions, log) {
    try {
        const result = await permissions.query({ name: 'local-network' });
        log(`Local network permission (diagnostic): ${result.state}`);
    } catch {
        log('Local network permission query unavailable; browser connection result is authoritative');
    }
}

export class EchoProbe {
    constructor(log, setBusy, createSocket = url => new WebSocket(url),
        schedule = setTimeout, cancel = clearTimeout) {
        this.log = log;
        this.setBusy = setBusy;
        this.createSocket = createSocket;
        this.schedule = schedule;
        this.cancel = cancel;
        this.active = undefined;
    }

    start(address, port) {
        if (this.active) return;
        let endpoint;
        try {
            endpoint = buildProbeEndpoint(address, port);
        } catch (error) {
            this.log(`FAIL: ${error.message}`);
            return;
        }
        this.log(`Endpoint: ${endpoint}`);
        this.setBusy(true);
        let socket;
        try {
            socket = this.createSocket(endpoint);
        } catch (error) {
            this.log(`FAIL: WebSocket constructor: ${error instanceof Error ? error.message : String(error)}`);
            this.setBusy(false);
            return;
        }
        const attempt = { socket, sent: false, matched: false, failed: false, timer: undefined };
        this.active = attempt;
        socket.binaryType = 'arraybuffer';
        const current = () => this.active === attempt;
        const fail = reason => {
            if (!current() || attempt.failed) return;
            attempt.failed = true;
            this.log(`FAIL: ${reason}`);
            this.close(attempt);
        };
        socket.onopen = () => {
            if (!current() || attempt.failed) return;
            this.log('WebSocket open');
            try {
                socket.send(EXPECTED.slice());
                attempt.sent = true;
                this.log('Sent 5 binary bytes: 44 4f 00 ff 7f');
            } catch (error) {
                fail(`WebSocket send: ${error instanceof Error ? error.message : String(error)}`);
            }
        };
        socket.onmessage = event => {
            if (!current() || attempt.failed) return;
            if (!attempt.sent || attempt.matched || !exactEcho(event.data)) {
                fail('Unexpected, nonbinary or mismatched echo');
                return;
            }
            attempt.matched = true;
            this.log('PASS: exact binary echo (5 bytes)');
            this.close(attempt, 1000);
        };
        socket.onerror = () => fail('WebSocket error; check permission, network, firewall and server logs');
        socket.onclose = event => {
            if (!current()) return;
            this.log(`Closed: ${event.code} (clean=${event.wasClean})`);
            if (attempt.matched && !attempt.failed && event.code === 1000 && event.wasClean) {
                this.log('PASS: echo session completed normally');
            } else {
                this.log('FAIL: echo session did not complete normally');
            }
            this.finish(attempt);
        };
        attempt.timer = this.schedule(() => {
            if (!current()) return;
            this.log('FAIL: probe timeout; check permission and reachability, then retry manually');
            this.close(attempt);
            this.finish(attempt);
        }, ATTEMPT_TIMEOUT_MS);
    }

    close(attempt, code) {
        if (attempt.socket.readyState >= 2) return;
        try {
            if (code === undefined) attempt.socket.close();
            else attempt.socket.close(code);
        } catch (error) {
            this.log(`WebSocket close error: ${error instanceof Error ? error.message : String(error)}`);
        }
    }

    finish(attempt) {
        if (this.active !== attempt) return;
        this.cancel(attempt.timer);
        this.active = undefined;
        this.setBusy(false);
    }

    stop() {
        if (!this.active) return;
        const attempt = this.active;
        this.close(attempt);
        this.finish(attempt);
    }
}

function initializePage() {
    const output = document.getElementById('log');
    output.textContent = '';
    const log = message => {
        const lines = output.textContent.split('\n').slice(-199);
        output.textContent = [...lines, `${new Date().toLocaleTimeString()} ${message}`].join('\n');
        output.scrollTop = output.scrollHeight;
    };
    const hostIp = document.getElementById('hostIp');
    const port = document.getElementById('port');
    const connect = document.getElementById('connectButton');
    const gpu = document.getElementById('gpuButton');
    const permission = document.getElementById('permissionButton');
    const hosted = window.location.protocol === 'https:' && window.isSecureContext && window.top === window;
    log(`Origin: ${window.location.origin}`);
    log(`Secure context: ${window.isSecureContext}`);
    log(`Top-level page: ${window.top === window}`);
    log(`WebGPU available: ${Boolean(navigator.gpu)}`);
    log(`Browser: ${navigator.userAgent}`);
    if (!hosted) {
        log('FAIL: use the approved public HTTPS origin in a top-level browser tab');
        connect.disabled = true;
    }
    const probe = new EchoProbe(log, busy => {
        connect.disabled = busy || !hosted;
        hostIp.disabled = busy;
        port.disabled = busy;
    });
    gpu.addEventListener('click', async () => {
        gpu.disabled = true;
        try {
            await checkGpu(navigator.gpu, window.isSecureContext, log);
        } finally {
            gpu.disabled = false;
        }
    });
    permission.addEventListener('click', async () => {
        permission.disabled = true;
        try {
            await checkPermission(navigator.permissions, log);
        } finally {
            permission.disabled = false;
        }
    });
    connect.addEventListener('click', () => {
        if (hosted) probe.start(hostIp.value, port.value);
    });
    window.addEventListener('pagehide', () => probe.stop());
}

if (typeof document !== 'undefined') initializePage();
