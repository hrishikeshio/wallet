import { expect, it, mock } from "bun:test"
import { createAccountOnboarding } from "./accountOnboarding"

const fixture = () => {
  const channel = new MessageChannel()
  const surface = {
    closed: false,
    close: mock(() => {
      surface.closed = true
    }),
    postMessage: () => {},
    reveal: () => {},
    source: {} as WindowProxy
  }
  const onboarding = createAccountOnboarding()
  onboarding.retain({
    port: channel.port1,
    surface,
    nonce: `0x${"01".repeat(32)}`
  })
  return { channel, surface, onboarding }
}

it("only the attempt that retained a surface can close it", async () => {
  const { channel, surface, onboarding } = fixture()
  try {
    const failedAttempt = onboarding.scope()
    failedAttempt.close()
    expect(surface.close).not.toHaveBeenCalled()
    const first = onboarding.scope()
    first.retain({
      port: channel.port1,
      surface,
      nonce: `0x${"01".repeat(32)}`
    })
    const replacement = new MessageChannel()
    const nextSurface = { ...surface, closed: false, close: mock(() => {}) }
    const second = onboarding.scope()
    second.retain({
      port: replacement.port1,
      surface: nextSurface,
      nonce: `0x${"02".repeat(32)}`
    })
    first.close()
    expect(nextSurface.close).not.toHaveBeenCalled()
    second.close()
    await onboarding.wait()
    expect(nextSurface.close).toHaveBeenCalledTimes(1)
    replacement.port2.close()
  } finally {
    onboarding.close()
    channel.port2.close()
  }
})

it("keeps onboarding open until a matching dismissal arrives", async () => {
  const { channel, surface, onboarding } = fixture()
  let dismissed = false
  const waiting = onboarding.wait().then(() => {
    dismissed = true
  })
  const message = {
    type: "slice-wallet:onboarding-dismissed",
    version: 1,
    nonce: `0x${"01".repeat(32)}`
  }
  try {
    channel.port1.dispatchEvent(
      new MessageEvent("message", {
        data: { ...message, nonce: `0x${"02".repeat(32)}` }
      })
    )
    channel.port1.dispatchEvent(
      new MessageEvent("message", { data: { ...message, version: 2 } })
    )
    await Promise.resolve()
    expect(dismissed).toBe(false)
    expect(surface.close).not.toHaveBeenCalled()
    channel.port1.dispatchEvent(new MessageEvent("message", { data: message }))
    await waiting
    expect(surface.close).toHaveBeenCalledTimes(1)
    onboarding.close()
    expect(surface.close).toHaveBeenCalledTimes(1)
  } finally {
    onboarding.close()
    channel.port2.close()
  }
})

it("a superseded scope cannot retain over the winner, and replacing retention releases its waiter", async () => {
  const { channel, surface, onboarding } = fixture()
  const originalWaiter = onboarding.wait()
  const replacement = new MessageChannel()
  const replacementSurface = {
    ...surface,
    closed: false,
    close: mock(() => {})
  }
  try {
    expect(
      onboarding
        .scope(() => false)
        .retain({
          port: replacement.port1,
          surface: replacementSurface,
          nonce: `0x${"02".repeat(32)}`
        })
    ).toBe(false)
    expect(surface.close).not.toHaveBeenCalled()
    expect(
      onboarding.scope().retain({
        port: replacement.port1,
        surface: replacementSurface,
        nonce: `0x${"02".repeat(32)}`
      })
    ).toBe(true)
    await originalWaiter
    expect(surface.close).toHaveBeenCalledTimes(1)
    expect(replacementSurface.close).not.toHaveBeenCalled()
  } finally {
    onboarding.close()
    channel.port2.close()
    replacement.port2.close()
  }
})

for (const externallyClosed of [false, true]) {
  it(`settles onboarding after ${externallyClosed ? "native surface closure" : "explicit cleanup"}`, async () => {
    const { channel, surface, onboarding } = fixture()
    try {
      if (externallyClosed) surface.closed = true
      else onboarding.close()
      await onboarding.wait()
      expect(surface.close).toHaveBeenCalledTimes(1)
    } finally {
      onboarding.close()
      channel.port2.close()
    }
  })
}
