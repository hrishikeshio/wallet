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
  onboarding.retain({ port: channel.port1, surface, nonce: "0x01" })
  return { channel, surface, onboarding }
}

it("keeps onboarding open until a matching dismissal arrives", async () => {
  const { channel, surface, onboarding } = fixture()
  let dismissed = false
  const waiting = onboarding.wait().then(() => {
    dismissed = true
  })
  const message = {
    type: "slice-wallet:onboarding-dismissed",
    version: 1,
    nonce: "0x01"
  }
  try {
    channel.port1.dispatchEvent(
      new MessageEvent("message", { data: { ...message, nonce: "0x02" } })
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
