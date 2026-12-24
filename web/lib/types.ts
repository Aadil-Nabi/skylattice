export interface Customer {
  id: string;
  name: string;
  email: string;
  dob?: string;
  phone?: string;
  address?: string;
  createdAt: string;
  updatedAt: string;
}

export interface CustomerInput {
  name: string;
  email: string;
  dob?: string;
  phone?: string;
  address?: string;
}

export interface Payment {
  id: string;
  customerId: string;
  cardholder: string;
  cardNumber?: string;
  cardLast4: string;
  expiry?: string;
  createdAt: string;
}

export interface PaymentInput {
  cardholder: string;
  cardNumber: string;
  expiry: string;
}

export interface RawCustomer {
  note: string;
  provider: string;
  stored_at_rest: {
    id: string;
    name: string;
    email: string;
    dob_enc: string;
    phone_enc: string;
    address_enc: string;
  };
  decrypted_in_app: {
    dob: string;
    phone: string;
    address: string;
  };
}

export type QuantumRisk = "safe" | "vulnerable";

export interface CryptoComponent {
  name: string;
  purpose: string;
  algorithm: string;
  family: "symmetric" | "asymmetric" | "hash";
  quantumRisk: QuantumRisk;
  migrateTo?: string;
  notes?: string;
  codeLang?: string;
  codeBefore?: string;
  codeAfter?: string;
}

export interface CryptoBOM {
  service: string;
  generatedAt: string;
  fieldProvider: string;
  pqcMode?: boolean;
  summary: {
    total: number;
    safe: number;
    vulnerable: number;
    appVulnerable?: number;
    pkiPending?: number;
  };
  verdict: string;
  components: CryptoComponent[];
  legend: { safe: string; vulnerable: string };
}
