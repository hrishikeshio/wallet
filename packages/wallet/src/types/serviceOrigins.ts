/** Slice's services the SDKs call: the Slice API, Slice ID and the ID registry. */
export type SliceService = "api" | "id" | "registry"

export type SliceServiceOrigins = Readonly<Record<SliceService, string>>
