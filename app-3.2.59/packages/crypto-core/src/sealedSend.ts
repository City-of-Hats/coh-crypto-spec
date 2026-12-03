/**
 * Phase 3 sealed-sender send body + DR-bound inbound attribution.
 */

export type SealedSendBodyInput = {
  pairId: number
  content: string
  clientEncrypted: boolean
  deliveryToken: string | null
  recipientHatCode: string
  senderDeviceId: string | null
  devicePayloads?: Record<string, string>
  messageGroupId?: string
  /** Legacy bridge / plaintext — must send sender_hat_code */
  useLegacySender: boolean
  senderHatCode: string
}

export function buildSealedSendBody(input: SealedSendBodyInput): Record<string, unknown> {
  const body: Record<string, unknown> = {
    pair_id: input.pairId,
    content: input.content,
    client_encrypted: input.clientEncrypted,
    sender_device_id: input.senderDeviceId,
  }
  if (input.messageGroupId) body.message_group_id = input.messageGroupId
  if (input.devicePayloads && Object.keys(input.devicePayloads).length > 0) {
    body.device_payloads = input.devicePayloads
  }

  if (input.useLegacySender || !input.clientEncrypted) {
    body.sender_hat_code = input.senderHatCode
    return body
  }

  if (!input.deliveryToken) {
    throw new Error('sealed_send_missing_delivery_token')
  }
  body.delivery_token = input.deliveryToken
  body.recipient_hat_code = input.recipientHatCode
  return body
}

export type InboundAttributionResult =
  | { kind: 'bound'; senderHatCode: string; telemetry?: string }
  | { kind: 'unbound'; displayContent: string; telemetry: 'attribution_unbound_legacy' }
  | { kind: 'mismatch'; senderHatCode: string; telemetry: 'sealed_sender_mismatch' }

const UNBOUND_PLACEHOLDER = '\u{1F512} [Sender unverified]'

export function resolveInboundAttribution(args: {
  /** Decrypted on a distinct inbound peer DR chain (not static-key legacy). */
  drBoundInbound: boolean
  peerHat: string
  myHat: string
  sealedSender?: string
  /** Plaintext message after openSealedPayload (for display). */
  message: string
}): InboundAttributionResult {
  const { drBoundInbound, peerHat, myHat, sealedSender, message: _message } = args
  void _message

  if (!drBoundInbound) {
    return {
      kind: 'unbound',
      displayContent: UNBOUND_PLACEHOLDER,
      telemetry: 'attribution_unbound_legacy',
    }
  }

  const drDerivedSender = peerHat
  if (sealedSender && sealedSender !== drDerivedSender && sealedSender !== myHat) {
    return {
      kind: 'mismatch',
      senderHatCode: drDerivedSender,
      telemetry: 'sealed_sender_mismatch',
    }
  }
  if (sealedSender && sealedSender !== drDerivedSender) {
    return {
      kind: 'mismatch',
      senderHatCode: drDerivedSender,
      telemetry: 'sealed_sender_mismatch',
    }
  }

  return { kind: 'bound', senderHatCode: drDerivedSender }
}

export function isInboundFromSelf(args: {
  myHat: string
  myDeviceId: string | null | undefined
  serverSenderHatCode?: string | null
  senderDeviceId?: string | null
}): boolean {
  if (args.senderDeviceId && args.myDeviceId && args.senderDeviceId === args.myDeviceId) {
    return true
  }
  if (args.serverSenderHatCode && args.serverSenderHatCode === args.myHat) {
    return true
  }
  return false
}
