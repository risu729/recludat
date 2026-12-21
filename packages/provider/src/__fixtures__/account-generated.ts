// Public synthetic compatibility fixture generated once using official SDK
// 0.2.0-main.1034 / 7de8f13a14b56068167160f88d55231f916cf16a.
// This is SDK-generated compatibility data, not an independent known-answer vector.
// Reproduction: PureCrypto.encrypt_user_key_with_master_password(base64Decode(
// V2_DECRYPTED_USER_KEY from crypto.ts), "asdfasdfasdf", v2UnlockSalt,
// {argon2id:{iterations:6,memory:32,parallelism:4}}). Encryption uses a random IV.
// The contained key ID is recorded by the official v2-fixtures.ts for that COSE key.
export const v2UnlockSalt = "synthetic-v2-unlock-salt";
export const v2MasterWrappedUserKey =
  "2.tsz6ir4JD4yVTTi0J5MoTA==|JZY6izYp3p6X/4pk/s1TKoTeYhCsm1Ip9soGSMkMva+VL+EwRNcNlG03JxDKxYq5oiCtoi5XR3sjFS/WeZVv0ydBySHYs8NadhbmPlaHFk4=|8itBDxFUoB/81IsCTLSDqkt8Ia6PuSiO/jRBQlz4FtI=";
export const v2ContainedKeyId = "b16642850e9a7bd0fe6658f98e8dfdf1";
// Public keys derived once from the recorded synthetic private/signing-key fixtures.
// The RSA public key came from PureCrypto.unwrap_decapsulation_key/rsa_extract_public_key
// (SDK 0.2.0-main.1034); the V1/V2 RSA public keys are identical. The ML-DSA-44 verifying
// key came from bitwarden-crypto at SDK 69320d32 (0.2.0-main.1374):
// SigningKey::from_cose(V2_SIGNING_KEY decrypted with V2_DECRYPTED_USER_KEY)
//   .to_verifying_key().to_cose(), base64.
export const accountPublicKey =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz/+1jPJ1HqcaCdKrTPms8XJcvnmd9alI42U2XF/4GMNTM5KF1gI6snhR/23ZLatZRFMHoK8ZCMSpGNkjLadArz52ldceTvBOhQUiWylkZQ4NfNa3xIYJubXOmkeDyfNuyLxVZvcZOko9PdT+Qx2QxDrFi2XNo2I7aVFd19/COIEkex4mJ0eA3MHFpKCdxYbcTAsGID8+kVR9L84S1JptZoG8x+iB/D3/Q4y02UsQYpFTu0vbPY84YmW03ngJdxWzS8X4/UJI/jaEn5rO4xlU5QcL0l4IybP5LRpE9XEeUHATKVOG7eNfpe9zDfKV2qQoofQMH9VvkWO4psaWDjBSdwIDAQAB";
export const accountVerifyingKey =
  "pQEHAlDhT6pmgI0FZSIiU2IWfklBAzgvBIECIFkFIBbbApFIVFL9EgnpDaEsWYfRqom3TLwR56Whg46wGMX+kAJmztiWJVNi+VwhviAmNQw2R+QGOr05LI6B/DkJ+24zlz8OiHRPz0iV4pi5fgeDrFlMws8dxQYogZvToAphh3Zwkq8VwNiNT9n0gw29DH9rhiA1S3d2uA3KprV3wL/+trhpUsf/gkFm2g96CL02BK9F4ydeU8/TQMBBNd5Z729dO73MS3qQOTGf86Qk2C1EtmpyEUzqDncvkLpkYrIlXlQbyAIr/7G4XccC2xLnkWm5nPeivBOHc0jwR2nyit7UfVLDc1uzF/O73M677Z332CPQd8LeH6NHudy1TS2Orv1ecWPmfFrY2iwpiIYv/H3CGwJeXeyEWDrFKpi1S/gN5/7t1OVgZKzpdiUrKhDS5e45gtg9jyufSDFVL6++6ZH1kiTXf33sPOQCu/wAUIysE6nUV8vrwZmkAJgOPKMkksifBX+txq/twJPY+Ms42atoONCljSTui9+c/W88h4GzNt6iifr1BlMyWqvE47/eOrU5Nnj4fxwXbjJXQMA1mAImP7qLUy2je9Qr/fbqNGmCjNlI8WqK62FzGTIWLu28+Z5CMk2fMFquojnB+cefiUie7VDE7ebQ3O+Gwwo4QFKlMr+QhCnwuDM0udrJphBjO3BPWmoSzVJN6ndGmaJ9q7eWY1+XG+Tdb9sH2MeFKIrBVGgz82vn+vN3dBa5fsaBBq+VFD1TwEm+nieekEh8K94Y2RxSaAIazvZrYc+1yrYMe8Ng7BXZOKJ6LnW/i94qGsAzO9LybLRa22DPn7oKkr1Ak784yon33Gnm+FTBRPOUyC7ptCndFPIHrVaQ5A+uwaptIhIb+xf8EPovCK0zT1M1qWphu2qfCjT93zjWet0wKGjikIaVcehmIxhbCVn1UZJ28ml/vpnGUyub9rFkK1lGIVEs/Zj25+aN42fNsVzxtZJwIrQDveQ1leqZtdYECxjVMQDJRv13LRztojcJiWPlsfvGXIbH2JIgoZACI/XNfRH3ifr2+j5Qmr/zSgCYJnpMZPa1S0hNEZSK9y+7cbJPUupvYr/S5H+rS/bD1KhJWzOpP7oVUMPkKd7X17X00Ho/WLxSmwkzyqORa/ON6K7/tPFmO/x+n/PKJnCCAVw8jHUDwnPDbQ97Ft924WIXVIEq8jV8lBAcBd5Clx33E+YzcA8B2h7JMsgCjQP6WKIDC8o1K4XqtM5/d6XjyHWIlLdmfjXTP22J+k9TfT1g7t/muP7Es+MnlgIJFVPwg840Bz8lGSVNzXdhIh12xzbnF6IqxqqmPy+FPOaaW9h3fr9UE2O10OfzxG7Fz4yFf2oQuoRgTJqdwNES7IrCy/Xe9gtDgR4Q3VgfV6OhpU1Sh08+Kp6PsiiFGWd1HMLN+ioJpM+n6v7WsLkBZHPZgM6TaBRSsLomBoJC9sfIeB1gu6f2+pAIYF3BTwU9xK6wl++43jC6mOXtypWkeCtDbB3luFNc27QouR08pgAipUGUCXdGpg7/sgpxnxD0CwaN6j7/yZb18R27Ltej5y8QVvEOjimmIH+sijbkh8LPkX23pFTB5bUz8lvEXe92hUnfgRx2XpDza6yBNudQyUUtsZ6KbyIBP2q4IqrzM4s02bXthatBhW/Ar2uyFqanPmK8HTe+cz1i0H7cSNuHgPMIji41LR5UpJwdcAPcv/4slluyKimUvzXV0733IHCKuUwONw7TzXw+fQ4PkYNAuv4horzt2D0="; // betterleaks:allow synthetic test vector
