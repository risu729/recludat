// Enrollment and subsequent fresh reads share one snapshot order.
// The server's sync queries have no guaranteed row order. Hash and serve
// the same admitted bytes, including the order used for pagination.
function compare(left, right) {
  return left === right ? 0 : left < right ? -1 : 1;
}

function by(key) {
  return (left, right) => compare(left[key], right[key]);
}

function byMembers(left, right) {
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    const order = compare(left[i], right[i]);
    if (order) return order;
  }
  return left.length - right.length;
}

export function orderPrepared(prepared) {
  const { encryptedMetadata, uriMatchContext } = prepared;
  const { equivalentDomains } = uriMatchContext;
  return {
    ...prepared,
    organizationKeys: prepared.organizationKeys.toSorted(by("organizationId")),
    ciphers: prepared.ciphers.toSorted(by("id")).map((cipher) => ({
      ...cipher,
      // Only collection membership is a set. Fields, URIs, credentials,
      // history, attachments and any sealed blob retain their exact order.
      collectionIds: cipher.collectionIds.toSorted(compare),
    })),
    unavailableItems: prepared.unavailableItems.toSorted(by("itemId")),
    encryptedMetadata: {
      ...encryptedMetadata,
      folders: encryptedMetadata.folders.toSorted(by("id")),
      collections: encryptedMetadata.collections.toSorted(by("id")),
    },
    uriMatchContext: {
      ...uriMatchContext,
      // Pateat checks direct group membership. Keep each group separate,
      // retaining overlaps, multiplicity and the unavailable sentinel.
      equivalentDomains: Array.isArray(equivalentDomains)
        ? equivalentDomains.map((group) => group.toSorted(compare)).toSorted(byMembers)
        : equivalentDomains,
    },
  };
}
