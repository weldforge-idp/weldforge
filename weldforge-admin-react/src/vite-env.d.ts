/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_BASE?: string
  /** Public base domain for the OIDC-continuation same-origin redirect guard,
   *  e.g. `weldforge.org`. Falls back to the current host's registrable base. */
  readonly VITE_PUBLIC_BASE_DOMAIN?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
