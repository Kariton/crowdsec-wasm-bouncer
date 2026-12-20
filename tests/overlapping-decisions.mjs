// Run after make build with node --test tests/overlapping-decisions.mjs
// Drive real filter callbacks with a controlled LAPI stream and clock so that
// neither server-side deduplication nor scheduling affects the overlap tests
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const module = new WebAssembly.Module(readFileSync(new URL(
    "../target/wasm32-wasip1/release/crowdsec_wasm_bouncer.wasm", import.meta.url
)));

function filter(maxRanges = 4096, shared = new Map()) {
    const reports = [];
    let conflict;
    const config = JSON.stringify({ crowdsec: {
        lapi: { enabled: true, cluster: "lapi", sync_freq: 1, key: "test", max_range_decisions: maxRanges },
        appsec: { enabled: false, cluster: "appsec", key: "test" },
    } });
    let wasm, body, source, status, lapiStatus;
    let now = 1_700_000_000_000;
    let token = 0;
    let context = 1;
    const memory = () => Buffer.from(wasm.memory.buffer);
    const read = (p, n) => memory().toString("utf8", p, p + n);

    function send(value, ptr, len) {
        if (value === undefined) return 1; // NotFound
        const bytes = Buffer.from(value);
        const address = wasm.proxy_on_memory_allocate(bytes.length);
        bytes.copy(memory(), address);
        memory().writeUInt32LE(address, ptr);
        memory().writeUInt32LE(bytes.length, len);
        return 0;
    }

    const host = {
        proxy_get_buffer_bytes(type, start, size, ptr, len) {
            assert.ok(type === 7 || type === 4);
            return send(type === 7 ? config : body.subarray(start, start + size), ptr, len);
        },
        proxy_get_property(key, size, ptr, len) {
            if (read(key, size) === "plugin_root_id") return 1;
            assert.equal(read(key, size), "source\0address");
            return send(source, ptr, len);
        },
        proxy_get_header_map_value(type, key, size, ptr, len) {
            const headers = { ":path": "/", ":method": "GET", ":authority": "test" };
            return send(type === 6 ? String(lapiStatus) : headers[read(key, size)], ptr, len);
        },
        proxy_get_current_time_nanoseconds(ptr) {
            memory().writeBigUInt64LE(BigInt(now) * 1_000_000n, ptr);
            return 0;
        },
        proxy_http_call(...args) {
            memory().writeUInt32LE(++token, args.at(-1));
            return 0;
        },
        proxy_get_shared_data(key, size, ptr, len, cas) {
            const row = shared.get(read(key, size));
            if (!row) return 1;
            memory().writeUInt32LE(row.version, cas);
            return send(row.data, ptr, len);
        },
        proxy_set_shared_data(key, size, ptr, len, cas) {
            const name = read(key, size);
            const version = shared.get(name)?.version ?? 0;
            if (name === conflict || (cas && cas !== version)) return 8; // CasMismatch
            if (ptr) {
                const data = Buffer.from(memory().subarray(ptr, ptr + len));
                shared.set(name, { data, version: version + 1 });
            } else {
                shared.delete(name);
            }
            return 0;
        },
        proxy_send_local_response(code) { status = code; return 0; },
        proxy_log(level, ptr, len) {
            const message = read(ptr, len);
            if (message.startsWith("LAPI sync mode=")) {
                const fields = message.slice("LAPI sync ".length).split(" ");
                reports.push(Object.fromEntries(fields.map(pair => pair.split("="))));
            }
            return 0;
        },
        proxy_set_tick_period_milliseconds: () => 0,
        proxy_set_effective_context: () => 0,
        environ_sizes_get: () => 0,
        environ_get: () => 0,
        random_get(ptr, len) { memory().fill(42, ptr, ptr + len); return 0; },
    };
    const imports = {};
    for (const { module: namespace, name } of WebAssembly.Module.imports(module)) {
        const group = imports[namespace] ??= {};
        group[name] = host[name] ?? (() => assert.fail("Unexpected host call " + name));
    }
    wasm = new WebAssembly.Instance(module, imports).exports;
    wasm._initialize?.();
    wasm.proxy_on_context_create(1, 0);
    assert.equal(wasm.proxy_on_configure(1, Buffer.byteLength(config)), 1);

    return {
        failWrite(key) { conflict = key; },
        expectSync(expected) {
            assert.equal(reports.length, 1);
            const report = reports.shift();
            for (const [key, value] of Object.entries(expected)) {
                assert.equal(report[key], String(value), key);
            }
        },
        advance(ms) { now += ms; },
        sync(add, deleted = [], responseStatus = 200) {
            this.syncRaw(JSON.stringify({ new: add, deleted }), responseStatus);
        },
        syncRaw(payload, responseStatus = 200) {
            lapiStatus = responseStatus;
            now += 1000;
            body = Buffer.from(payload);
            const previous = token;
            wasm.proxy_on_tick(1);
            assert.equal(token, previous + 1);
            wasm.proxy_on_http_call_response(1, token, 1, body.length, 0);
        },
        check(ip, expected) {
            source = ip.includes(":") ? "[" + ip + "]:80" : ip;
            status = 200;
            wasm.proxy_on_context_create(++context, 1);
            const action = wasm.proxy_on_request_headers(context, 3, 1);
            wasm.proxy_on_delete(context);
            assert.equal(status, expected, ip);
            assert.equal(action, expected === 200 ? 0 : 1);
        },
    };
}

function ban(value, duration = "1h") {
    const scope = value.includes("/") ? "Range" : "Ip";
    return { type: "ban", scope, value, duration, scenario: "overlap" };
}

test("sync diagnostics track effective targets and last success across workers", () => {
    const shared = new Map();
    const first = filter(1, shared);
    const second = filter(1, shared);
    const bans = [
        ban("192.0.2.9/32"), ban("2001:db8::1/128"),
        { ...ban("198.51.100.1/24"), scope: "Ip", origin: "lists" },
        ban("2001:db8:1::/48"),
    ];
    first.sync(bans);
    const last = 1_700_000_001_000;
    first.expectSync({
        mode: "full", outcome: "success", status: 200, last_success_ms: last,
        new_ip4: 1, new_ip6: 1, new_range4: 1, new_range6: 1, corrected: 1, applied: 4,
    });
    second.advance(1000);
    second.sync([
        ban("bad"), ban("192.0.2.2", "-1s"), ban("192.0.2.3", "bad"),
        { ...ban("10.0.0.0/8"), scope: "Ip" }, { ...ban("192.0.2.4"), type: "captcha" },
    ], bans);
    second.expectSync({
        mode: "incremental", outcome: "partial", last_success_ms: last,
        deleted_ip4: 1, deleted_ip6: 1, deleted_range4: 1, deleted_range6: 1,
        invalid: 1, expired: 1, default_ttl: 1, scope_skipped: 1, unsupported: 1, applied: 1,
    });
    second.syncRaw("{");
    second.expectSync({ outcome: "failed", error: "json", bytes: 1, last_success_ms: last });
    second.sync([]);
    second.expectSync({ mode: "full", outcome: "success", last_success_ms: last + 3000 });
});

test("sync diagnostics count only published writes on overflow and CAS failure", () => {
    const vm = filter(1);
    const range = ban("10.0.0.0/8");
    vm.sync([range, ban("192.0.2.0/24"), range, ban("198.51.100.0/24")]);
    vm.expectSync({ outcome: "failed", error: "cap", capped: 2, applied: 0, last_success_ms: 0 });
    vm.failWrite("crowdsec_ranges_v6_3");
    vm.sync([range, ban("2001:db8::/32"), ban("192.0.2.9")]);
    vm.expectSync({
        outcome: "failed", error: "range_write", cas_conflicts: 1, applied: 1, last_success_ms: 0,
    });
    vm.failWrite(undefined);
    vm.sync([range]);
    vm.expectSync({ mode: "full", outcome: "success", applied: 1, cas_conflicts: 0 });
});

test("malformed stream responses leave host and subnet decisions unchanged", () => {
    const vm = filter();
    const previous = [ban("192.0.2.9"), ban("2001:db8:1::/48")];
    const replacement = [ban("198.51.100.1/32"), ban("2001:db8:2::/48")];
    const delta = JSON.stringify({ new: replacement, deleted: previous });
    for (const payload of [delta.slice(0, -2), delta + " trailing"]) {
        vm.sync(previous);
        vm.syncRaw(payload);
        vm.check("192.0.2.9", 403);
        vm.check("2001:db8:1::9", 403);
        vm.check("198.51.100.1", 503);
        vm.check("2001:db8:2::9", 503);
    }
    vm.sync(replacement);
    vm.check("192.0.2.9", 200);
    vm.check("2001:db8:1::9", 200);
    vm.check("198.51.100.1", 403);
    vm.check("2001:db8:2::9", 403);
});

for (const [family, parent, child, ip, sibling, outside] of [
    ["IPv4", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3", "10.1.2.4", "10.2.0.1"],
    ["IPv6", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::1", "2001:db8:1::2", "2001:db8:2::1"],
]) {
    const suffix = family === "IPv4" ? "/32" : "/128";

    test(family + " recovery drops missing hosts and replaces IDs on retained hosts", () => {
        const vm = filter();
        const bare = { ...ban(ip), id: 11 };
        const prefix = { ...ban(ip + suffix), scope: "Ip", id: 12 };
        const other = { ...ban(sibling + suffix), id: 13 };
        vm.sync([bare, prefix]);
        vm.sync([other], [bare]);
        vm.check(ip, 403);
        vm.check(sibling, 403);
        vm.sync([bare]);
        vm.sync([], [], 503);
        vm.check(ip, 403);
        vm.check(outside, 503);
        vm.sync([prefix]);
        vm.check(sibling, 200);
        vm.check(ip, 403);
        vm.sync([], [prefix]);
        vm.check(ip, 200);
    });

    test(family + " only list subnets under Ip consume range slots", () => {
        const vm = filter(1);
        const subnet = { ...ban(child), scope: "Ip", origin: "lists" };
        const host = { ...ban(ip + suffix), scope: "Ip", id: 14 };
        vm.sync([host, { ...subnet, origin: "cscli" }, { ...subnet, origin: undefined }]);
        vm.check(ip, 403);
        vm.check(sibling, 200);
        vm.sync([subnet, ban(outside + suffix)]);
        vm.check(sibling, 403);
        vm.check(outside, 403);
        vm.sync([], [{ ...subnet, origin: "cscli" }]);
        vm.check(sibling, 403);
        vm.sync([], [subnet, ban(outside + suffix)]);
        vm.check(sibling, 200);
        vm.check(outside, 200);
        vm.check(ip, 403);
    });

    test(family + " host prefix refresh survives a same-batch deletion and falls back on expiry", () => {
        const vm = filter();
        const host = { ...ban(ip + suffix, "2s"), scope: "Ip", id: 15 };
        vm.sync([host]);
        vm.sync([host], [host]);
        vm.sync([], [{ ...host, type: "captcha" }]);
        vm.check(ip, 403);
        vm.sync([ban(child)]);
        vm.check(ip, 403);
        vm.sync([], [ban(child)]);
        vm.check(ip, 200);
    });

    test(family + " covering bans expire before more specific bans", () => {
        const vm = filter();
        vm.sync([ban(parent, "1s"), ban(child, "2s"), ban(ip, "3s")]);
        vm.check(outside, 403);
        vm.advance(1000);
        vm.check(outside, 200);
        vm.check(sibling, 403);
        vm.advance(1000);
        vm.check(sibling, 200);
        vm.check(ip, 403);
        vm.advance(1000);
        vm.check(ip, 200);
    });

    test(family + " expired exact and narrow bans fall back to the covering ban", () => {
        const vm = filter();
        vm.sync([ban(ip, "1s"), ban(child, "2s"), ban(parent, "3s")]);
        vm.advance(2000);
        vm.check(ip, 403);
        vm.advance(1000);
        vm.check(ip, 200);
    });

    test(family + " deletion, refresh and re-add preserve independent bans", () => {
        const vm = filter();
        vm.sync([ban(parent), ban(child, "1s"), ban(ip)]);
        vm.sync([ban(child, "2s")], [ban(parent)]);
        vm.advance(1000);
        vm.check(outside, 200);
        vm.check(sibling, 403);
        vm.sync([], [ban(child)]);
        vm.check(sibling, 200);
        vm.check(ip, 403);
        vm.sync([ban(parent), ban(child)], [ban(ip)]);
        vm.sync([], [ban(child)]);
        vm.check(ip, 403);
        vm.sync([], [ban(parent)]);
        vm.check(ip, 200);
    });
}

test("IPv4-mapped host prefixes match native IPv4 across updates", () => {
    const vm = filter();
    const host = { ...ban("::ffff:192.0.2.9/128"), scope: "Ip", id: 16 };
    vm.sync([host]);
    vm.check("192.0.2.9", 403);
    vm.check("::ffff:192.0.2.9", 403);
    vm.check("192.0.2.10", 200);
    vm.sync([], [{ ...host, value: "192.0.2.9/32" }]);
    vm.check("192.0.2.9", 200);
});
