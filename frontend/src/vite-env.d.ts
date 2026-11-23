/// <reference types="vite/client" />

declare module "cytoscape-fcose" {
  const ext: (cy: unknown) => void;
  export default ext;
}

declare module "world-atlas/countries-110m.json" {
  const topology: Record<string, unknown>;
  export default topology;
}

declare module "world-atlas/land-110m.json" {
  const topology: Record<string, unknown>;
  export default topology;
}

interface ImportMetaEnv {
  readonly VITE_API_BASE?: string;
  // App/image version, baked in at Docker build time (e.g. "v29"); falls back to "dev" locally.
  readonly VITE_APP_VERSION?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
