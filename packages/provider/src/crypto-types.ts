// Only the provider's data boundary. The browser adapter checks the implementation
// separately, so using these types does not require installing the private SDK.
import type { Tagged } from "type-fest";

// Preserve the upstream brands, including its opaque UUIDs. A UUID from one
// namespace cannot be substituted for another, even if their wire formats match.
export type UserId = Tagged<unknown, "UserId">;
type CipherId = Tagged<unknown, "CipherId">;
type CollectionId = Tagged<unknown, "CollectionId">;
type OrganizationId = Tagged<unknown, "OrganizationId">;
type FolderId = Tagged<unknown, "FolderId">;
export type EncString = Tagged<string, "EncString">;
export type KeyId = Tagged<string, "KeyId">;
export type SignedPublicKey = Tagged<string, "SignedPublicKey">;
export type SymmetricKey = Tagged<string, "SymmetricKey">;
export type UnsignedSharedKey = Tagged<string, "UnsignedSharedKey">;

export type Kdf =
  | { pBKDF2: { iterations: number } }
  | { argon2id: { iterations: number; memory: number; parallelism: number } };

export type MasterPasswordUnlockData = {
  kdf: Kdf;
  masterKeyWrappedUserKey: EncString;
  salt: string;
  containedKeyId?: KeyId;
};

export type WrappedAccountCryptographicState =
  | { V1: { private_key: EncString } }
  | {
      V2: {
        private_key: EncString;
        signing_key: EncString;
        signed_public_key: SignedPublicKey;
        security_state: string;
      };
    };

export type InitOrgCryptoRequest = {
  organizationKeys: Map<OrganizationId, UnsignedSharedKey>;
};

export type Folder = { id: FolderId | undefined; name: EncString; revisionDate: string };
export type Collection = {
  id: CollectionId | undefined;
  organizationId: OrganizationId;
  name: EncString;
  externalId: string | undefined;
  defaultUserCollectionEmail: string | undefined;
  hidePasswords: boolean;
  readOnly: boolean;
  manage: boolean;
  type: 0 | 1;
  hasEnabledAccessRule?: boolean;
};

// The encrypted item and the strict view have the same field names for most
// properties. Text changes from EncString to string, while timestamps, flags
// and identifiers keep their original types.
type Fields<Text, Keys extends string> = Partial<Record<Keys, Text>>;

type Credential<Text> = {
  credentialId: Text;
  keyType: Text;
  keyAlgorithm: Text;
  keyCurve: Text;
  keyValue: Text;
  rpId: Text;
  userHandle?: Text;
  userName?: Text;
  counter: Text;
  rpName?: Text;
  userDisplayName?: Text;
  discoverable: Text;
  creationDate: string;
};
export type Fido2CredentialView = Credential<string>;

type Login<Text> = {
  username?: Text;
  password?: Text;
  passwordRevisionDate?: string;
  totp?: Text;
  uris?: { uri?: Text; match?: 0 | 1 | 2 | 3 | 4 | 5; uriChecksum?: Text }[];
  autofillOnPageLoad?: boolean;
  httpAuthenticationEnabled?: boolean;
  fido2Credentials?: Credential<Text>[];
};
export type LoginView = Login<string>;

type Attachment<Text, Key> = {
  id?: string;
  url?: string;
  size?: string;
  sizeName?: string;
  fileName?: Text;
  key?: Key;
};
export type AttachmentView = Attachment<string, SymmetricKey | undefined>;

type LinkedFieldId =
  | 100
  | 101
  | 300
  | 301
  | 302
  | 303
  | 304
  | 305
  | 400
  | 401
  | 402
  | 403
  | 404
  | 405
  | 406
  | 407
  | 408
  | 409
  | 410
  | 411
  | 412
  | 413
  | 414
  | 415
  | 416
  | 417
  | 418;

type TravelDocumentFields =
  | "dateOfBirth"
  | "issuingCountry"
  | "issuingAuthority"
  | "issueDate"
  | "expirationDate";

type Item<Text> = {
  id?: CipherId;
  organizationId?: OrganizationId;
  folderId?: FolderId;
  collectionIds: CollectionId[];
  type: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
  favorite: boolean;
  reprompt: 0 | 1;
  organizationUseTotp: boolean;
  edit: boolean;
  permissions?: { delete: boolean; restore: boolean };
  viewPassword: boolean;
  localData?: { lastUsedDate?: string; lastLaunched?: string };
  creationDate: string;
  revisionDate: string;
  deletedDate?: string;
  archivedDate?: string;
  notes?: Text;
  login?: Login<Text>;
  secureNote?: { type: 0 };
  card?: Fields<Text, "cardholderName" | "expMonth" | "expYear" | "code" | "brand" | "number">;
  identity?: Fields<
    Text,
    | "title"
    | "firstName"
    | "middleName"
    | "lastName"
    | "address1"
    | "address2"
    | "address3"
    | "city"
    | "state"
    | "postalCode"
    | "country"
    | "company"
    | "email"
    | "phone"
    | "ssn"
    | "username"
    | "passportNumber"
    | "licenseNumber"
  >;
  bankAccount?: Fields<
    Text,
    | "bankName"
    | "nameOnAccount"
    | "accountType"
    | "accountNumber"
    | "routingNumber"
    | "branchNumber"
    | "pin"
    | "swiftCode"
    | "iban"
    | "bankContactPhone"
  >;
  driversLicense?: Fields<
    Text,
    | TravelDocumentFields
    | "firstName"
    | "middleName"
    | "lastName"
    | "licenseNumber"
    | "issuingState"
    | "licenseClass"
  >;
  passport?: Fields<
    Text,
    | TravelDocumentFields
    | "surname"
    | "givenName"
    | "sex"
    | "birthPlace"
    | "nationality"
    | "passportNumber"
    | "passportType"
    | "nationalIdentificationNumber"
  >;
  fields?: { name?: Text; value?: Text; type: 0 | 1 | 2 | 3; linkedId?: LinkedFieldId }[];
  passwordHistory?: { password: Text; lastUsedDate: string }[];
};

export type Cipher = Item<EncString> & {
  key?: EncString;
  name?: EncString;
  sshKey?: { privateKey: EncString; publicKey?: EncString; fingerprint?: EncString };
  attachments?: Attachment<EncString, EncString>[];
  data?: string;
  partialData?: string;
};

export type CipherView = Item<string> & {
  key?: SymmetricKey | undefined;
  name: string;
  sshKey?: { privateKey: string; publicKey: string; fingerprint: string };
  attachments?: AttachmentView[];
  attachmentDecryptionFailures?: AttachmentView[];
  partial?: boolean;
};
