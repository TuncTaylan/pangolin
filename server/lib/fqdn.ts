import { resolve4, resolve6 } from "node:dns/promises";
import logger from "@server/logger";
import ipaddr from "ipaddr.js";

const MIN_TTL_MS = 5_000;
const MAX_TTL_MS = 5 * 60_000;
const FAILURE_RETRY_MS = 30_000;

type FqdnCacheEntry = {
    ipv4: Set<string>;
    ipv6: Set<string>;
    expiresAt: number;
    retryAt: number;
};

type FamilyResult = {
    addresses: Set<string>;
    ttlMs: number;
};

const cache = new Map<string, FqdnCacheEntry>();
const pending = new Map<string, Promise<Set<string>>>();

function getTtlMs(ttls: number[]) {
    const ttlMs = ttls.length > 0 ? Math.min(...ttls) : MAX_TTL_MS;
    return Math.max(MIN_TTL_MS, Math.min(ttlMs, MAX_TTL_MS));
}

async function queryAddresses(hostname: string) {
    const [aResult, aaaaResult] = await Promise.allSettled([
        resolve4(hostname, { ttl: true }),
        resolve6(hostname, { ttl: true })
    ]);

    const toFamilyResult = (
        result:
            | PromiseFulfilledResult<Array<{ address: string; ttl: number }>>
            | PromiseRejectedResult
    ): FamilyResult | null => {
        if (result.status !== "fulfilled") return null;

        const records = result.value;
        return {
            addresses: new Set(records.map((record) => record.address)),
            ttlMs: getTtlMs(
                records
                    .map((record) => record.ttl * 1000)
                    .filter((ttl) => Number.isFinite(ttl) && ttl >= 0)
            )
        };
    };

    const ipv4 = toFamilyResult(aResult);
    const ipv6 = toFamilyResult(aaaaResult);
    if (!ipv4 && !ipv6) {
        throw new Error(`No A or AAAA records found for ${hostname}`);
    }

    return {
        ipv4,
        ipv6,
        hasFailure: !ipv4 || !ipv6,
        ttlMs: getTtlMs(
            [ipv4?.ttlMs, ipv6?.ttlMs].filter(
                (ttl): ttl is number => ttl !== undefined
            )
        )
    };
}

/**
 * Resolve an FQDN to its current A/AAAA addresses. DNS failures retain the
 * last known-good answers (including a failed address family) and retry soon.
 */
export async function resolveFqdn(hostname: string): Promise<Set<string>> {
    const key = hostname.trim().replace(/\.$/, "").toLowerCase();
    const now = Date.now();
    const cached = cache.get(key);

    if (cached && cached.retryAt > now) {
        return new Set([...cached.ipv4, ...cached.ipv6]);
    }
    if (cached && !cached.retryAt && now < cached.expiresAt) {
        return new Set([...cached.ipv4, ...cached.ipv6]);
    }

    const existingRequest = pending.get(key);
    if (existingRequest) return existingRequest;

    const request = (async () => {
        try {
            const result = await queryAddresses(key);
            const entry: FqdnCacheEntry = {
                ipv4: result.ipv4?.addresses ?? cached?.ipv4 ?? new Set(),
                ipv6: result.ipv6?.addresses ?? cached?.ipv6 ?? new Set(),
                expiresAt: result.hasFailure
                    ? Number.POSITIVE_INFINITY
                    : Date.now() + result.ttlMs,
                retryAt: result.hasFailure
                    ? Date.now() + Math.min(FAILURE_RETRY_MS, result.ttlMs)
                    : 0
            };
            cache.set(key, entry);
            return new Set([...entry.ipv4, ...entry.ipv6]);
        } catch (error) {
            logger.warn(`Unable to resolve access-rule FQDN ${key}`, {
                error
            });
            if (cached) {
                cached.retryAt = Date.now() + FAILURE_RETRY_MS;
                cached.expiresAt = Number.POSITIVE_INFINITY;
                return new Set([...cached.ipv4, ...cached.ipv6]);
            }
            const emptyEntry: FqdnCacheEntry = {
                ipv4: new Set(),
                ipv6: new Set(),
                expiresAt: Number.POSITIVE_INFINITY,
                retryAt: Date.now() + FAILURE_RETRY_MS
            };
            cache.set(key, emptyEntry);
            return new Set<string>();
        } finally {
            pending.delete(key);
        }
    })();

    pending.set(key, request);
    return request;
}

/** Compare a connecting client IP with the cached DNS answer for a rule. */
export async function isIpInFqdn(clientIp: string, hostname: string) {
    const addresses = await resolveFqdn(hostname);
    try {
        const normalizedClientIp = ipaddr.process(clientIp).toString();
        return [...addresses].some((address) => {
            try {
                return ipaddr.process(address).toString() === normalizedClientIp;
            } catch {
                return false;
            }
        });
    } catch {
        return false;
    }
}
