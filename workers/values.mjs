// The values that can be replaced, by the item type that has them. Both the
// MCP Worker and Vault use these names. "custom" needs the field's name.
const shared = ["name", "notes", "custom"];
export const slots = {
  1: [...shared, "username", "password", "totp"],
  2: shared,
  3: [...shared, "cardholderName", "brand", "number", "expMonth", "expYear", "code"],
  4: [
    ...shared,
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
export const slotNames = [...new Set(Object.values(slots).flat())];

// Every change that Recludat can make, as its records name them.
export const operations = [
  "create-login",
  "add-field",
  "create-note",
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
