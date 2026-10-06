import type { SliceService, SliceServiceOrigins } from "../types/serviceOrigins"

const productionOrigins: SliceServiceOrigins = {
  api: "https://api.slice.so",
  id: "https://id.slice.so",
  registry: "https://id-registry.slice.so"
}

/**
 * The origin of one of Slice's services. Every Slice SDK reaches Slice's
 * hosted services through it, and the published packages reach nothing else:
 * no option, parameter or environment variable selects another deployment.
 */
export const getSliceServiceOrigin = (service: SliceService): string =>
  productionOrigins[service]
