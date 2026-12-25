// The values that can be replaced, by the item type that has them. Both the
// MCP Worker and Vault use these names. "custom" needs the field's name.
const shared = ["name", "notes", "custom"];
export const contents = {
  card: ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
  identity: [
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passportNumber",
    "licenseNumber",
  ],
};
// The readable properties of the item types that Bitwarden added later.
export const newer = {
  sshKey: ["publicKey", "fingerprint"],
  bankAccount: [
    "bankName",
    "nameOnAccount",
    "accountType",
    "accountNumber",
    "routingNumber",
    "branchNumber",
    "swiftCode",
    "iban",
    "bankContactPhone",
  ],
  driversLicense: [
    "firstName",
    "middleName",
    "lastName",
    "dateOfBirth",
    "licenseNumber",
    "issuingCountry",
    "issuingState",
    "issueDate",
    "expirationDate",
    "issuingAuthority",
    "licenseClass",
  ],
  passport: [
    "surname",
    "givenName",
    "dateOfBirth",
    "sex",
    "birthPlace",
    "nationality",
    "issuingCountry",
    "passportNumber",
    "passportType",
    "nationalIdentificationNumber",
    "issuingAuthority",
    "issueDate",
    "expirationDate",
  ],
};
export const slots = {
  1: [...shared, "username", "password", "totp"],
  2: shared,
  3: [...shared, ...contents.card],
  4: [...shared, ...contents.identity],
  // The public key and the fingerprint follow from the private key.
  5: [...shared, "privateKey"],
  6: [...shared, ...newer.bankAccount, "pin"],
  7: [...shared, ...newer.driversLicense],
  8: [...shared, ...newer.passport],
};

// The values among them that no tool returns. An item read describes them
// under the same names, with their length and kinds of characters only.
export const secrets = {
  1: ["password", "totp"],
  2: [],
  3: ["number", "code"],
  4: [],
  5: ["privateKey"],
  6: ["pin"],
  7: [],
  8: [],
};
export const secretNames = [...new Set(Object.values(secrets).flat())];
export const slotNames = [...new Set(Object.values(slots).flat())];

// Every change that Recludat can make, as its records name them.
export const operations = [
  "create-login",
  "add-field",
  "create-note",
  "create-item",
  "create-folder",
  "rename-folder",
  "delete-folder",
  "move",
  "favorite",
  "archive",
  "unarchive",
  "trash",
  "restore",
  "set-values",
  "edit-uris",
  "restore-values",
  "restore-uris",
];
