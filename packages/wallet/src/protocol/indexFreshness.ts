/**
 * How old Slice's index of a chain may be, in seconds, before it is stale
 * there. The indexer scans as soon as a Slice module logs, and otherwise
 * every heartbeat: 2.5 hours on Optimism, 20 minutes on Arbitrum and at most
 * a minute elsewhere; while its subscription is down or paused, every
 * minute. Each limit allows a heartbeat plus 30 minutes. Until then the index
 * is the answer, its negatives included, and readers take the chain only
 * once it is stale or can't be reached.
 */
const indexMaxAgeSeconds: Readonly<Record<number, number>> = {
  10: 3 * 60 * 60,
  42161: 50 * 60
}
const defaultIndexMaxAgeSeconds = 30 * 60

/** The age past which Slice's index of `chainId` is stale, in seconds. */
export const getSliceIndexMaxAgeSeconds = (chainId: number) =>
  indexMaxAgeSeconds[chainId] ?? defaultIndexMaxAgeSeconds
