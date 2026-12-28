declare module "wasm-swift-demangler/dist/index.browser.js" {
	export interface InitializeOptions {
		module?: WebAssembly.Module | BufferSource | Response;
	}
	export default function initialize(options?: InitializeOptions): Promise<(name: string) => string>;
}
