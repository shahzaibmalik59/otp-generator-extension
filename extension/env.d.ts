// The few WebExtension APIs the popup and the settings page use (Chrome, Edge and Firefox all provide them).
interface ExtStorageArea {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}
declare const chrome: {
  storage: { session: ExtStorageArea; local: ExtStorageArea };
  tabs: {
    captureVisibleTab(windowId?: number, options?: { format?: 'png' | 'jpeg'; quality?: number }): Promise<string>;
    create(props: { url: string }): Promise<unknown>;
  };
  windows: { getCurrent(): Promise<{ id?: number; incognito: boolean }> };
  runtime: { openOptionsPage(): Promise<void>; getURL(path: string): string; getManifest(): { version: string } };
};

/** true only in the automated-test build (dist-extension/chrome-test); the store builds are compiled without the hooks. */
declare const __TEST_HOOKS__: boolean;
