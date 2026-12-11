import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkStatus,
  PaymosPaymentChannelStatus,
  PaymosRefundMode,
  PaymosRefundStatus,
  PaymosSimulateDepositStage,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./constants.js";

export type DepositNetworkCode = PaymosDepositNetwork | (string & {});
export type WithdrawalNetworkCode = PaymosWithdrawalNetwork | (string & {});
export type CurrencyCode = PaymosCurrency | (string & {});
export type CryptoAssetCode = PaymosCryptoAsset | (string & {});

export interface InvoiceProduct {
  title: string;
  description?: string | null | undefined;
  quantity: number;
  unit_amount: string;
}

export interface InvoiceOrder {
  external_id: string;
  client_id?: string | null;
  amount: string;
  currency: CurrencyCode;
  network?: DepositNetworkCode | null;
  products?: InvoiceProduct[] | null;
}

export interface InvoiceTransfer {
  tx_hash: string;
  amount: string;
  status: "confirming" | "confirmed" | (string & {});
  created_at: number;
  confirmed_at?: number | null;
  required_confirmations?: number | null;
  estimated_confirmation_at?: number | null;
  explorer_url?: string | null;
}

export interface InvoicePayment {
  currency: CryptoAssetCode;
  network: DepositNetworkCode;
  chain_id?: number | null;
  contract_address?: string | null;
  expected: string;
  address?: string | null;
  exchange_rate?: string | null;
  paid?: string | null;
  remaining?: string | null;
  fee?: string | null;
  net?: string | null;
  transfers?: InvoiceTransfer[] | null;
}

export interface Invoice {
  invoice_id: string;
  project_id: string;
  status: PaymosInvoiceStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: InvoiceOrder;
  payment?: InvoicePayment | null;
  created_at: number;
  updated_at: number;
  expires_at?: number | null;
  completed_at?: number | null;
  paid_late_at?: number | null;
}

export interface InvoiceListItem {
  invoice_id: string;
  project_id: string;
  external_order_id: string;
  client_id?: string | null;
  status: PaymosInvoiceStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  amount: string;
  currency: CurrencyCode;
  network?: DepositNetworkCode | null;
  created_at: number;
  expires_at?: number | null;
  completed_at?: number | null;
  paid_late_at?: number | null;
}

export interface InvoiceListPage {
  items: InvoiceListItem[];
  next_cursor: string | null;
}

export interface CreateInvoiceParams {
  project_id: string;
  amount: string;
  currency: CurrencyCode;
  external_order_id: string;
  network?: DepositNetworkCode | null | undefined;
  customer_fee_percent?: number | null | undefined;
  client_id?: string | null | undefined;
  products?: readonly InvoiceProduct[] | null | undefined;
}

export interface ListInvoicesParams {
  project_id?: string | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
  status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  external_order_id?: string | undefined;
  created_from?: number | undefined;
  created_to?: number | undefined;
}

export interface ConfirmInvoicePaymentParams {
  currency: CryptoAssetCode;
  network: DepositNetworkCode;
}

export interface PaymentChannelToken {
  symbol: CryptoAssetCode;
  minimum_deposit?: string | null;
}

export interface PaymentChannelNetwork {
  network: DepositNetworkCode;
  status: PaymosPaymentChannelNetworkStatus | (string & {});
  address?: string | null;
  tokens: PaymentChannelToken[];
}

export interface PaymentChannel {
  id: string;
  project_id: string;
  external_id: string;
  status: PaymosPaymentChannelStatus | (string & {});
  is_accepting_payments: boolean;
  is_fully_provisioned: boolean;
  is_test: boolean;
  applied_fee_percent: number;
  customer_fee_percent: number;
  networks: PaymentChannelNetwork[];
  created_at: number;
  updated_at: number;
}

export interface PaymentChannelListPage {
  items: PaymentChannel[];
  next_cursor: string | null;
}

export interface CreatePaymentChannelParams {
  project_id: string;
  external_id: string;
}

export interface ListPaymentChannelsParams {
  project_id?: string | undefined;
  external_id?: string | undefined;
  status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[] | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface SimulatePaymentChannelDepositParams {
  amount: string;
  currency: CryptoAssetCode;
  network: DepositNetworkCode;
  stage?: PaymosSimulateDepositStage | undefined;
}

export interface PaymentChannelDeposit {
  id: string;
  payment_channel_id: string;
  project_id: string;
  payment_channel_external_id: string;
  status: PaymosPaymentChannelDepositStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  currency: CryptoAssetCode;
  network: DepositNetworkCode;
  chain_id?: number | null;
  contract_address?: string | null;
  gross: string;
  fee: string;
  net: string;
  applied_fee_percent?: number | null;
  customer_fee_percent?: number | null;
  tx_hash: string;
  transfer_id?: string | null;
  source_address?: string | null;
  destination_address: string;
  block_height?: number | null;
  first_included_block_timestamp?: number | null;
  explorer_url?: string | null;
  created_at: number;
  updated_at: number;
  confirmed_at?: number | null;
}

export interface PaymentChannelDepositFeedBlockage {
  deposit_id: string;
  reason: string;
}

export interface PaymentChannelDepositFeedPage {
  items: PaymentChannelDeposit[];
  next_cursor: string;
  blocked?: PaymentChannelDepositFeedBlockage | null;
}

export interface ReadPaymentChannelDepositsParams {
  project_id?: string | undefined;
  payment_channel_id?: string | undefined;
  confirmed_from?: number | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface CreateRefundParams {
  invoice_id: string;
  mode: PaymosRefundMode;
  external_order_id: string;
}

export interface Refund {
  withdrawal_id: string;
  invoice_id: string;
  project_id: string;
  type: "refund";
  mode: PaymosRefundMode;
  external_order_id: string;
  status: PaymosRefundStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string | null;
  currency: CryptoAssetCode;
  network: DepositNetworkCode;
  destination_address: string;
  first_sender: string;
  tx_hash?: string | null;
  explorer_url?: string | null;
  created_at: number;
  completed_at?: number | null;
  failed_at?: number | null;
  cancelled_at?: number | null;
}

export interface RefundListPage {
  items: Refund[];
  next_cursor: string | null;
}

export interface ListRefundsParams {
  invoice_id?: string | undefined;
  status?: PaymosRefundStatus | readonly PaymosRefundStatus[] | undefined;
  created_from?: string | undefined;
  created_to?: string | undefined;
  cursor?: string | undefined;
  limit?: number | undefined;
}

export interface CreateWithdrawalParams {
  destination_address: string;
  network: WithdrawalNetworkCode;
  currency: CryptoAssetCode;
  amount: string;
  external_order_id: string;
}

export interface Withdrawal {
  withdrawal_id: string;
  external_order_id: string;
  status: PaymosWithdrawalStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string | null;
  currency: CryptoAssetCode;
  network: WithdrawalNetworkCode;
  destination_address: string;
  tx_hash?: string | null;
  explorer_url?: string | null;
  created_at: number;
  completed_at?: number | null;
  failed_at?: number | null;
  cancelled_at?: number | null;
}

export type WithdrawalListItem = Omit<Withdrawal, "tx_hash" | "explorer_url">;

export interface WithdrawalListPage {
  items: WithdrawalListItem[];
  next_cursor: string | null;
}

export interface ListWithdrawalsParams {
  limit?: number | undefined;
  cursor?: string | undefined;
  status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  external_order_id?: string | undefined;
  created_from?: number | undefined;
  created_to?: number | undefined;
}

export interface Balance {
  currency: CryptoAssetCode;
  available: string;
}

export interface ServerTimeResponse {
  server_time: number;
}

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: PaymosWebhookEventType | (string & {});
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export type {
  PaymosSimulateDepositStage,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
};
