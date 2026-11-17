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

/**
 * What Ponder's `latest_checkpoint` says the index holds: the timestamp of
 * its latest block, in seconds, and the last block it holds completely. A
 * checkpoint encodes the block's timestamp (10 digits), chain id (16), block
 * number (16), then a transaction index, event type and event index that are
 * all nines once the whole block is in. Ponder writes a block's rows and its
 * checkpoint in one transaction, so every row up to that block is there.
 * Null for anything else.
 */
export const decodeSliceIndexCheckpoint = (checkpoint: string) => {
  if (!/^[0-9]{75}$/.test(checkpoint)) return null
  const blockNumber = BigInt(checkpoint.slice(26, 42))
  const completed = /^9{33}$/.test(checkpoint.slice(42))
  return {
    blockNumber: completed ? blockNumber : blockNumber - 1n,
    timestamp: Number(checkpoint.slice(0, 10))
  }
}

/**
 * How long a reader waits for Slice's index to show a change it expects
 * (the block of a receipt it holds, or a state it was told to expect) before
 * it reads the chain once instead. The indexer scans on every chain as soon
 * as a Slice module logs, a few hundred milliseconds after the block; a wait
 * that runs out means the index is behind, and the chain answers.
 */
export const sliceIndexWaitMs = 4_000
/** How often a reader asks the index again while it waits. */
export const sliceIndexWaitIntervalMs = 150

const sleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms))

/**
 * Asks `attempt` until it answers or `timeoutMs` passes, every `intervalMs`.
 * `attempt` makes the one index query a question needs and returns its
 * answer once the index can give it (its checkpoint has reached the block
 * the caller waits for, or the expected state is there), or `undefined` to
 * wait. Returns `undefined` when the wait runs out: the caller then reads the
 * chain once. The first attempt runs at once, so an index already there
 * costs one query and no wait.
 */
export const waitForSliceIndex = async <T>(
  attempt: () => Promise<T | undefined>,
  {
    intervalMs = sliceIndexWaitIntervalMs,
    now = Date.now,
    timeoutMs = sliceIndexWaitMs,
    wait = sleep
  }: {
    intervalMs?: number
    now?: () => number
    timeoutMs?: number
    wait?: (ms: number) => Promise<void>
  } = {}
): Promise<T | undefined> => {
  const deadline = now() + timeoutMs
  for (;;) {
    const answer = await attempt()
    if (answer !== undefined) return answer
    const left = deadline - now()
    if (left <= 0) return undefined
    await wait(Math.min(intervalMs, left))
  }
}
