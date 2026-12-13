import { nutusFile, ensureNutusDir } from '../paths.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';

/**
 * New-store check. Fake shops built to fool shopping agents are usually brand
 * new, so before an AI pays a store Nutus looks up when the store's website was
 * registered (public RDAP records, the successor to WHOIS) and asks a person when
 * it is recent.
 *
 * Only the store's domain name is looked up — never what is being bought or how
 * much — and answers are cached for a week.
 */

export type Merchant = { name?: string; domain?: string };
export type StoreCheck = { domain: string; ageDays: number | null; isNew: boolean };

const NAME_KEYS = ['merchant', 'merchant_name', 'store', 'store_name', 'shop', 'vendor', 'seller', 'payee', 'payee_name', 'retailer', 'business', 'recipient_name'];
const URLISH_KEYS = ['url', 'website', 'domain', 'site', 'store_url', 'shop_url', 'merchant_url', 'checkout_url', 'product_url', 'link', 'merchant_domain', 'store_domain'];

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

/** Second-level suffixes where the registrable name has three labels (shop.co.uk). */
const TWO_PART_SUFFIXES = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.in', 'com.br', 'com.mx', 'co.za', 'com.cn', 'com.sg', 'com.tr', 'co.kr']);

/** The part of a host name a person registers: www.shop.example.co.uk → example.co.uk */
export function registrableDomain(host: string): string | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (!DOMAIN_RE.test(h)) return null;
  const labels = h.split('.');
  const lastTwo = labels.slice(-2).join('.');
  const take = TWO_PART_SUFFIXES.has(lastTwo) ? 3 : 2;
  return labels.length >= take ? labels.slice(-take).join('.') : null;
}

function domainFrom(value: string): string | null {
  const v = value.trim();
  try {
    if (/^https?:\/\//i.test(v)) return registrableDomain(new URL(v).hostname);
  } catch {
    return null;
  }
  return registrableDomain(v.replace(/\/.*$/, ''));
}

/** Finds the store in a payment tool's arguments: a name and, if any, its website. */
export function merchantOf(args: unknown): Merchant {
  const out: Merchant = {};
  const visit = (obj: unknown, depth: number) => {
    if (!isRecord(obj) || depth > 3) return;
    for (const [k, v] of Object.entries(obj)) {
      const key = k.toLowerCase().replace(/-/g, '_');
      if (typeof v === 'string') {
        if (!out.domain && (URLISH_KEYS.includes(key) || /^https?:\/\//i.test(v))) {
          const d = domainFrom(v);
          if (d) out.domain = d;
        }
        if (!out.name && NAME_KEYS.includes(key)) {
          out.name = v.slice(0, 120);
          if (!out.domain) {
            const d = domainFrom(v);
            if (d) out.domain = d;
          }
        }
      } else if (isRecord(v)) {
        visit(v, depth + 1);
      }
    }
  };
  visit(args, 0);
  return out;
}

type CacheEntry = { registered: string | null; checkedAt: string };
const CACHE_TTL_MS = 7 * 24 * 3600 * 1000;
const cachePath = () => nutusFile('domains.json');

function readCache(): Record<string, CacheEntry> {
  const parsed = readJsonFile(cachePath());
  if (!parsed?.ok || !isRecord(parsed.value)) return {};
  return parsed.value as Record<string, CacheEntry>;
}

function rdapBase(): string {
  return process.env.NUTUS_RDAP_BASE ?? 'https://rdap.org/domain/';
}

/** When the domain was registered (ISO date), from RDAP. Null when unknown. */
export async function lookupRegistration(domain: string, timeoutMs = 4000): Promise<string | null | undefined> {
  try {
    const res = await fetch(`${rdapBase()}${encodeURIComponent(domain)}`, {
      headers: { accept: 'application/rdap+json, application/json' },
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status === 404) return null; // not registered at all: treat as unknown age
    if (!res.ok) return undefined; // lookup failed; try again next time
    const body = (await res.json()) as unknown;
    if (!isRecord(body) || !Array.isArray(body.events)) return null;
    for (const e of body.events) {
      if (isRecord(e) && e.eventAction === 'registration' && typeof e.eventDate === 'string' && Number.isFinite(Date.parse(e.eventDate))) {
        return e.eventDate;
      }
    }
    return null;
  } catch {
    return undefined;
  }
}

/** How many days ago the domain was registered, using the cache. Null when it can't be told. */
export async function domainAgeDays(domain: string): Promise<number | null> {
  const cache = readCache();
  const hit = cache[domain];
  let registered: string | null | undefined;
  if (hit && Date.now() - Date.parse(hit.checkedAt) < CACHE_TTL_MS) {
    registered = hit.registered;
  } else {
    registered = await lookupRegistration(domain);
    if (registered !== undefined) {
      try {
        ensureNutusDir();
        const fresh = readCache();
        fresh[domain] = { registered, checkedAt: new Date().toISOString() };
        writeFileAtomic(cachePath(), `${JSON.stringify(fresh, null, 2)}\n`);
      } catch {
        // caching is best effort
      }
    }
  }
  if (!registered) return null;
  return Math.max(0, Math.floor((Date.now() - Date.parse(registered)) / 86_400_000));
}

export async function checkStore(args: unknown, newStoreDays: number): Promise<StoreCheck | null> {
  const { domain } = merchantOf(args);
  if (!domain) return null;
  const ageDays = await domainAgeDays(domain);
  return { domain, ageDays, isNew: ageDays !== null && ageDays < newStoreDays };
}
