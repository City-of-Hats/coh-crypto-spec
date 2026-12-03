// Typed view of the coh-groups-credential WebAssembly binding (E01-c1; permits E01-f).
export interface RawCredentialClient {
  exportState(): Uint8Array
  publicKey(): Uint8Array
  hasCredential(): boolean
  expiresMinute(): number
  requestFirst(): Uint8Array
  finishFirst(reply: Uint8Array): void
  requestRenew(): Uint8Array
  finishRenew(reply: Uint8Array): void
  present(context: Uint8Array, nowMinute: number): Uint8Array
  presentWithNym(context: Uint8Array, groupId: Uint8Array, nowMinute: number): Uint8Array
  nym(groupId: Uint8Array): Uint8Array
  free(): void
}
/** E01-f: the device's unspent ownership permits. */
export interface RawPermitWallet {
  exportState(): Uint8Array
  publicKey(): Uint8Array
  count(): number
  request(): Uint8Array
  finish(reply: Uint8Array): void
  spendFirst(context: Uint8Array): Uint8Array
  discardFirst(): void
  free(): void
}
export interface CredentialWasm {
  CredentialClient: { new (publicKey: Uint8Array): RawCredentialClient; importState(state: Uint8Array): RawCredentialClient }
  PermitWalletClient: { new (publicKey: Uint8Array): RawPermitWallet; importState(state: Uint8Array): RawPermitWallet }
}
