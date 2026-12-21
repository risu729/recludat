// Synthetic fixtures recorded by the official SDK at 7de8f13a14b56068167160f88d55231f916cf16a.
// GPL-3.0 upstream source. Paths below resolve against this immutable source tree:
// https://github.com/bitwarden/sdk-internal/tree/7de8f13a14b56068167160f88d55231f916cf16a
// These are public test vectors, never values read from a real account.

// crates/bitwarden-wasm-internal/integration-tests/tests/utils.ts
export const v1Email = "test@bitwarden.com";
export const v1Password = "asdfasdfasdf"; // betterleaks:allow synthetic test vector
export const v1Kdf = { pBKDF2: { iterations: 100_000 } } as const;
// crates/bitwarden-crypto/src/keys/kdf.rs
export const kdfPassword = "67t9b5g67$%Dh89n"; // betterleaks:allow synthetic test vector
export const kdfSalt = "test_key";
export const pbkdf2Expected = [
  31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167, 254,
  149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
];
export const argon2Expected = [
  207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147, 237, 47, 246,
  150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242,
];
// crates/bitwarden-vault/src/cipher/cipher.rs, test_decrypt_cipher_list_view.
export const legacyItemKey =
  "w2LO+nwV4oxwswVYCxlOfRUseXfvU03VzvKQHrqeklPgiMZrspUe6sOBToCnDn9Ay0tuCBn8ykVVRb7PWhub2Q=="; // betterleaks:allow synthetic test vector
export const legacyName =
  "2.d3rzo0P8rxV9Hs1m1BmAjw==|JOwna6i0zs+K7ZghwrZRuw==|SJqKreLag1ID+g6H1OdmQr0T5zTrVWKzD6hGy3fDqB0=";
export const legacyUsername =
  "2.EBNGgnaMHeO/kYnI3A0jiA==|9YXlrgABP71ebZ5umurCJQ==|GDk5jxiqTYaU7e2AStCFGX+a1kgCIk8j0NEli7Jn0L4=";
export const legacyPassword =
  "2.M7ZJ7EuFDXCq66gDTIyRIg==|B1V+jroo6+m/dpHx6g8DxA==|PIXPBCwyJ1ady36a7jbcLg346pm/7N/06W4UZxc1TUo="; // betterleaks:allow synthetic test vector

export function legacyCipher() {
  return {
    id: "090c19ea-a61a-4df6-8963-262b97bc6266",
    organizationId: null,
    folderId: null,
    collectionIds: [],
    key: null,
    name: legacyName,
    notes: null,
    type: 1,
    login: {
      username: legacyUsername,
      password: legacyPassword,
      passwordRevisionDate: null,
      uris: null,
      totp: null,
      autofillOnPageLoad: null,
      fido2Credentials: null,
    },
    identity: null,
    card: null,
    secureNote: null,
    sshKey: null,
    bankAccount: null,
    driversLicense: null,
    passport: null,
    favorite: false,
    reprompt: 0,
    organizationUseTotp: false,
    edit: true,
    permissions: null,
    viewPassword: true,
    localData: null,
    attachments: null,
    fields: null,
    passwordHistory: null,
    creationDate: "2024-01-30T17:55:36.150Z",
    deletedDate: null,
    revisionDate: "2024-01-30T17:55:36.150Z",
    archivedDate: null,
    data: null,
  };
}
export const v1PrivateKey =
  "2.kmLY8NJVuiKBFJtNd/ZFpA==|qOodlRXER+9ogCe3yOibRHmUcSNvjSKhdDuztLlucs10jLiNoVVVAc+9KfNErLSpx5wmUF1hBOJM8zwVPjgQTrmnNf/wuDpwiaCxNYb/0v4FygPy7ccAHK94xP1lfqq7U9+tv+/yiZSwgcT+xF0wFpoxQeNdNRFzPTuD9o4134n8bzacD9DV/WjcrXfRjbBCzzuUGj1e78+A7BWN7/5IWLz87KWk8G7O/W4+8PtEzlwkru6Wd1xO19GYU18oArCWCNoegSmcGn7w7NDEXlwD403oY8Oa7ylnbqGE28PVJx+HLPNIdSC6YKXeIOMnVs7Mctd/wXC93zGxAWD6ooTCzHSPVV50zKJmWIG2cVVUS7j35H3rGDtUHLI+ASXMEux9REZB8CdVOZMzp2wYeiOpggebJy6MKOZqPT1R3X0fqF2dHtRFPXrNsVr1Qt6bS9qTyO4ag1/BCvXF3P1uJEsI812BFAne3cYHy5bIOxuozPfipJrTb5WH35bxhElqwT3y/o/6JWOGg3HLDun31YmiZ2HScAsUAcEkA4hhoTNnqy4O2s3yVbCcR7jF7NLsbQc0MDTbnjxTdI4VnqUIn8s2c9hIJy/j80pmO9Bjxp+LQ9a2hUkfHgFhgHxZUVaeGVth8zG2kkgGdrp5VHhxMVFfvB26Ka6q6qE/UcS2lONSv+4T8niVRJz57qwctj8MNOkA3PTEfe/DP/LKMefke31YfT0xogHsLhDkx+mS8FCc01HReTjKLktk/Jh9mXwC5oKwueWWwlxI935ecn+3I2kAuOfMsgPLkoEBlwgiREC1pM7VVX1x8WmzIQVQTHd4iwnX96QewYckGRfNYWz/zwvWnjWlfcg8kRSe+68EHOGeRtC5r27fWLqRc0HNcjwpgHkI/b6czerCe8+07TWql4keJxJxhBYj3iOH7r9ZS8ck51XnOb8tGL1isimAJXodYGzakwktqHAD7MZhS+P02O+6jrg7d+yPC2ZCuS/3TOplYOCHQIhnZtR87PXTUwr83zfOwAwCyv6KP84JUQ45+DItrXLap7nOVZKQ5QxYIlbThAO6eima6Zu5XHfqGPMNWv0bLf5+vAjIa5np5DJrSwz9no/hj6CUh0iyI+SJq4RGI60lKtypMvF6MR3nHLEHOycRUQbZIyTHWl4QQLdHzuwN9lv10ouTEvNr6sFflAX2yb6w3hlCo7oBytH3rJekjb3IIOzBpeTPIejxzVlh0N9OT5MZdh4sNKYHUoWJ8mnfjdM+L4j5Q2Kgk/XiGDgEebkUxiEOQUdVpePF5uSCE+TPav/9FIRGXGiFn6NJMaU7aBsDTFBLloffFLYDpd8/bTwoSvifkj7buwLYM+h/qcnfdy5FWau1cKav+Blq/ZC0qBpo658RTC8ZtseAFDgXoQZuksM10hpP9bzD04Bx30xTGX81QbaSTNwSEEVrOtIhbDrj9OI43KH4O6zLzK+t30QxAv5zjk10RZ4+5SAdYndIlld9Y62opCfPDzRy3ubdve4ZEchpIKWTQvIxq3T5ogOhGaWBVYnkMtM2GVqvWV//46gET5SH/MdcwhACUcZ9kCpMnWH9CyyUwYvTT3UlNyV+DlS27LMPvaw7tx7qa+GfNCoCBd8S4esZpQYK/WReiS8=|pc7qpD42wxyXemdNPuwxbh8iIaryrBPu8f/DGwYdHTw=";
export const v1WrappedUserKey =
  "2.u2HDQ/nH2J7f5tYHctZx6Q==|NnUKODz8TPycWJA5svexe1wJIz2VexvLbZh2RDfhj5VI3wP8ZkR0Vicvdv7oJRyLI1GyaZDBCf9CTBunRTYUk39DbZl42Rb+Xmzds02EQhc=|rwuo5wgqvTJf3rgwOUfabUyzqhguMYb3sGBjOYqjevc=";

// e2e/wasm/tests/v2-fixtures.ts at SDK 69320d32 (0.2.0-main.1374): ML-DSA-44 signing key
export const v2Kdf = { argon2id: { iterations: 6, memory: 32, parallelism: 4 } } as const;
export const V2_PRIVATE_KEY =
  "7.g1gdowE6AAEReQMZARwEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYe16rmgYXX3Orgo6y5U5Z8eb+JHTGfcivWQTR+1rVWtHJhEm8G/AtE78Ud3S8qxZmstUKhC5u9xgPvx2e8Fe8QL80Dv0WoEsy0XEb+5EFd8xDlu7OBuCVv2MaoJ/XzAkbpn9IT1vMCPhvRuaktIWMNrQgJ1jnmqjTGObftA02sHnj938tLRNfilw8ln/PBO2GBZQVzTUYfnc+mBeedGyZAxhSxyUwtFB8h3HC/t9BGtLT/bm83Df8rwTc+rGFL5r+T6vczQ+6hvF6kKpUb37XwgLEDsc+J4UTb+4zHaDcTioOYq6Hki8PrsN9PWL57nkhRMi3fKgfz8GDtY+pjp7D9HYV6OMuveSK9l+h16enJwiFDy6XEx+eth4aHPT5hybnOfTWbkEIhUmPD3K2JKvUUxeL9Z6e1EtSylVitO4Lit485KYaY8VASW4MnAzPOUQVwZ4jowHr5X8g0jVtHiLeUuOwDGcqjO/q6//tkiCwjW/W79jk4eqMtqPbOl0XelYVmM4KZCslPZ+2IYS56g/gl8Q2Oj9UGq7QJCsZvV9rBNa4wS3uC9atoWWRqO2PTWkVTurakkK3Fc9VP2bC1lJaWoWVjYpyJJVZh77ktpD3VrFdrT62+de0iaWUAtAr/1ALToNzoTYu3ihyGb6FZMN//XLTKk8GhZGVCluEDClHnziBxCX7Qg/0HRiU7EjsYGhpFnmG2XkvZQb9Pds8gucTbmbUeVfjXZ/IOLm16G/tdit2VIf80zcsvhgxTYys4Cm12N+62fM3aT5L9lqWvBYOMDksy00/3uLPzWbLFWbKItaC1c+bceGS7UDrLim6Pm/Voo2jXCi6EHpXX2/THrJybRDwqmQi7UVWXR3aPx//q9busEXxRyeu0m4lq2AjhQWhOvfPjpJzNX1hRE9Bu7UKYJhUF6DAsXFFKpob0LoARpcjGLFLcO61yV6He2nQFAa+ULXxhrKbISzqO3Q2xMs2p3jQ4Ctm0T+03w9Y5/Yf1qNKaL6AayA2nf0thYgh+OHNEnnkFwvBnTyB5B32E+/cUy7bb3329Pz7h+ruLo5IhGZM5GiEjF4vOSZmZJZ1t2eR4U7oxX0VTpwFPPBUQ3O7A5C2l0g/pGCFda4QlgR5qRA09kaAd9VBSJbQABGH0zWlXNPAjPQ6M9CxxTv9lM/72RSzTvnJqjQNpWGQjYuTi++EN5QZ37Nmlcw9eSa6X1C97ADndWV46dlFowUUDXiczi+Q0bZmFtpvkRg0TWlicS/cURLIfpG7sGwgqIis5R4haQ+RDB1+4oC0xmncWqy7vMESW6trh+icEL2PybwGPnzdngUqEIw5fG9huX3BmxbJjukSjWWk2CH8AaY2lHRXttzpOhpfP9c1cmrwXXUuHwTFMiKdmdwSqGbgebUP25kB9priXO88Jri3Wb739KRV5M2k6/9AspCwpOqlKN6MZm2vElNI+cXSWMHeX3666p4ALr7Vu7+q7iw4s4cO09MMJWsaiTaZBsVRhdoocsej+091JM/yJ29TVDJEMp2vEiia8HQ4k2bH9W9XCB71cpygRMYTFRDJ3Yjly4MYg7whBQnkeu8IYagCY6UZ60V73qhKRZJKuiV6ZTC+objnMPMmi9Kd05WmYFab8ZDP8s4yhU0WJNXdZGwpX7pnoi0T+g/y94sfZNGs5QuKgNEX";
export const V2_SIGNING_KEY =
  "7.g1gcowE6AAEReQMYZQRQsWZChQ6ae9D+Zlj5jo398aEFWBhuyrTAdu+3y8YJWlKBfdotEItt7r6hGOJZBXJck5n99qNAKrGsn/anHAgVFNV8qbyMrh3X+hyF7F4yVDo2GLUckq91RK5oUCIjrjkZRPhuE4oKYcR0sAr6SM7JLXj/E+VyTNk5vyN3oluI8gMsuKqErWFqJC9pAhAXM8V8ju/x4f64IkA68NkWe3p0av6reJBaSrKjgMmP/fGtSegx2EMDnAu7BMf3p0VL3NJrFWOqyRhReJoVvxjXHqZryGuf81h3G7aPWoAUJNTLy1kYuqM6uEOgHo2Te8BKviM5I5sK8QDbc+8TgL9JNqckcDDnlYNhZLNpMlCr2OSgAMzKib4QP+Jf92jl4rtkpZ5MbQ7ZV8r5ojCZbbbRIKWGbILpHlgiyR3QlgoBYStlQ6PSDY8muSrYAWhT5ACecs2N7tsMAF+ri2I085YEbzYy7mioR39hKAcTAvQKumlYxBalam8Ic4JA2cma5V6SISknYP9XKjtzqJQrS9umLsK3kjr+aHvhhB3nCQhtKcwq+lQnTGHTYLlZx57ReJil3aGQeEA7SJR3QhGWRhM8TTxI9npIbOZ92/EMlWcVzuxBAK9/g5iYc2Eq/4HeodiQmJDXf6+wmzW8h5XfJsCkGOvHIr8BQpZEaC9NNAeMhDrJGYntV6NtsPLbM2x++dZR3drf8FtKO7jUd83b5O/FB8jwHto9WqEVNiIVZYeGJcRgbrzkngv9PGZWkqaAwrID7ZkA1etsjo3hnMKDAYKawujAOcz6QiPMg0GcSJIKWHtSU9pE0xnbevHxFbCgcuQVZ1EpeMx4p7UwYtstAgJkUs2vcLE1qWi2vaCDltDXmnGRWbDbl4atY1wjk1lrOQ9WNqNw8+dvOpay8V++EO3NovbflWvLb+OCM/iVDzkBYJ9GJ1mJ3QT2gPMrEmUWGCJZdGdemSoqzHDp6WSBelvuqCFxr7XRk+LjqVxNe5aZayucYkm7xYEmI6ygL9rticjYjot0imeMbEVZNz7QYtuOh385Y9ajArkK7KpwPy0Zfmqd8o2xh8Ov9pcw2PlZYwfCw808Namdi33SZRJgVt8lErk87hd0qNxdAY5vk9KPUmdNTLsMJ2+nWuNqgH6hPHijxOwi5TlaRERMZdepoq7LjLvW9QPpHtSDh28YSPSdWo4Dpc0kQlXttUu6KSmzMlelPNRPNafXK3tnAlyxTBGo1PEQymJWJAqLTWgEF4ai13QDjZnkcXR60XXRMu55fK2hoicND+rI9ienV0Q5ICM7RPNuEdiOTtd89cKO1CtD3wDiR+L3fy+PV+rSgz5uMYIXAetEmmHKV4NrIOxNJmzryoFcoCg9jjFYZqjUM3Mo//fC4Kx1r3lFhO6Md0pjcOzW91e3p4Qq7FKgxBisViKBJiqySVaLCCm711mLU0Pjz4RGyErUWamKr1CXaha8d90tbQsQyHkHf6aLtYYCsnUR+W/zjUFwIaPxjL03G8j/Csm+BqtD8YIoxdVSkMj8DMeVKrZ+LwM2FKi3+XMNYos1n8E+VY7HQKhqrWCMDzyVQdwal3iLKw4ropoGofgJ/jL8evbOCRRZ83GJOHqRgAK9jvhq16IeEYdGLx10W7CF2HDz/QmkcoDtpWtkvRCgPMV/Ze2r2+dujl8PHfY8kM6sWKPxPNww2vYBy1VnIn5x6FRBNNfh6e5I/jXkD1gCs906pCdXBP07288FnFq7NOKpasyVxpEACo7NAo/XwQQaME8ipVvnH0T5TDnhhkCLKrx5Z8N2gUKmfAfeTgOPs0EgQ0+mrK7tUJ7KsU1TBPLhS+DzqHA75IV/zOMbzaM1DhO++2E73bOwIZZ7JKWAJUFSJBudfedH1xMBvKFRAm8n1HOAASKipROmfTYglMDRHwgdtdxpqw==";
export const V2_SECURITY_STATE =
  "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";
export const V2_SIGNED_PUBLIC_KEY =
  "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";
export const V2_DECRYPTED_USER_KEY =
  "pQEEAlCxZkKFDpp70P5mWPmOjf3xAzoAARF5BIQDBAUGIFggCFcd6XLISUfLaITyU9yimrYHacdS5XhBayO2663jdSUB"; // betterleaks:allow synthetic test vector

// crates/bitwarden-vault/src/cipher/blob/sealed.rs
export const blobWrappingKey =
  "z27dMz/RK4wboY/Ako0YVFr9jaiSjgQQyGkTZ4LIuNrOXyeDAjeD41qbhVKl0OSjP3QuN9xmAJQE8+V5/Tl7ig=="; // betterleaks:allow synthetic test vector
export const sealedBlob =
  '{"format_version":1,"wrapped_cek":"2.LQJf2BbznXX+NelBY4pSJg==|txMmjZEOhSMA7Jrm+rZt1LDfA6s3G2QU5Z8MqO4nG9s2ZXuzSLU/iYOUXD8xw+eHVSu7IUHu1LsCm4SLf+ZhkX5QIo4hJT3DHSbgu6VPUC0=|yuU/EWQWyihf2Yh9lQ1NP+zTROEpnXoRS//GfxDgC4k=","envelope":"g1hLpQE6AAERbwN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLmNib3ItcGFkZGVkBFBoHnjLne8MPV72YPXuskd6OgABOIECOgABOIABoQVYGA00vxb7gF7Y3SUyoCMy34C1HrB3fSY3jVhxZXQmmotGEIwwRlG+SpTcyTl5m4lUnozWrjAYfWitl1+cz457Wq3iDW/MvrHE7c1g38QJxY6t1yhQL0dQy9DyDXQDiWGPtYzic2Ay+GtrlIERN37wOdhQ1HZDeoobHL+aKomvPTems/Ta2SqWC9HfE38="}';

// Synthetic account adapters for the independently recorded item/blob vectors.
// Existing upstream test-only RSA DER rewrapped with Node AES256-CBC/HMAC-SHA256,
// fixed public IV 000102030405060708090a0b0c0d0e0f; generated outside SDK tests.
export const blobPrivateKey =
  "2.AAECAwQFBgcICQoLDA0ODw==|9Cz1JJrYECbxDrao/xCnbN/P/ZXCVc15mq8yQHmCxcSlP46s1LIMjTdaVCQtyKAZmEyDsoCIGv5/mlNXMc+rrqdrrJY29IsxWWPRjbQkQGrNeOvwT54Ymui2ck2Z3dn3/95qdPc8XnhKYZX9SZyyjboFMaC78tTAucdUNaDX8tfViDj/EI5Whie55c17WzAAK9oPFJfWcQVhXLSPWL0+BrbNkLn3SPJEge6VblJev3cP1TMGx/3PVf/F+YJY54RrlA486kLOzusH8FbudKfCRFw6/NUcokZPrbDEFnSr3fmPvME9PDU5IaJ/EdjD6BNZ/xUVuy52fM28/iGJhDaTeymhAKePMXER67Tht7mqSQKxHlMAxe3iHo3GRClEajyNySm+xisVgTtu2UcAu0gcyqqS0AZa6r4RrxRiP9BxbGRmZF8FN+Ev/mv0HrNIkx8iHIA3By7S1/QnGz8q2h2/+YKeF9rZV7njyNFmIM0cVqCTsA71hc2kiOstMRWosWLSjTVT+GR4Eu2EdDcUz+nbBdLxNKXXoesUfntsZySSmzyLP35zGcMK/NeTKS9/NHlhN0gvMg2f+CEdT3rg2DpnLMRzltdfc4GJ3mOgqRVjqHRQgdGwHw1zGrS25faD4C9csBoSnNdqNwJuHVvgELQY3jqlcAflSu2cCw8tjAZBxsbyLbPNaxBHWeEssdGrh3fu7CQh5MXWoJgQDRCwGlUYgsF5VjsAFnPhfkNPrHEBU5xE1qhOJyQUaQ4DT6KY48olbxrMuYWIrV1Uo4ck1JxeUZARpG3zQ6WS/TL/Flx+gxiL+6hwK9gUm5YpcmgWBUBN5HckoA6swRgI2o4MMsx0mgh+4su6a3j4tUqXLv+xR6TlyidFKGXrwiwlOv9h0p/SfQHGwTuCNZlMZkdHk9RG+nwYXTMbJclGkUrDopBIx1xqSuCiWGkvKQl0iyVvA3LpevItRl+z3VkIjL/9CtC565drl0SeocquusUuk+eO0kNiwVhJ0go8d7MV7LwYO7jptrc8OpTKdSYP1XZgOFV5oNLjFAhXViubesyVc8Rcgf/hi/41r8J3BBZXcZJ1AAE5Vzky0/LFotq1JKX0XR+R8u/ZwpIMt6JwqFnljrsWsCWv1QLpdGnYkEqwUumQ+4gqPs8WhFK+QMI3PFUuKLHoREqneMNx9QtvmokD4qYQG9WLsHTYIys0eY2IXlRiZx/oE+l9SXr7MPJdHrmuQgi4tPA3WmZxqROVBhUPuGCOkfyobldyhX5GE/vX1KrQW8822R3Bxv04ozybdCk1rh4CV1l73N3MYk6eSh7OjSeBekR7erJPF155XCbhhJjPTneD1ZEsyKBV0u9Mc9ijpf/dW2R2zMEY0NH8RH1CPIOrllMeHJ0+2u5uO7QrcCi3NXvo8YxziQb3MqwEqKlzhVCo1nLk8aErj95+sorWgkdcL+q8DIC9HoyNnY4rFRfyahi1kpWAynAHIn7Dw0rhF4ccVo+EczuxcqPJ6bHUVhzeLD83GZAy9SvrpM3SUVqU2xX0xSx720MDubD0KvxnpClqrEFDxcQTwgfEbcVprEaNTCYFca57GHNOQ7BO/PXkKAjnu06GZG4xlLoUa5HTOoeP87ISH5i/DfVoFqi4nnF/Dz4=|aro0+RJ6+IL/PCquOydzM/7b4Q14WxeE8kRncEIr0DI=";

// crates/bitwarden-wasm-internal/integration-tests/tests/org-fixtures.ts
export const ORG_ACCOUNT_MASTER_KEY_WRAPPED_USER_KEY =
  "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
export const ORG_ACCOUNT_PRIVATE_KEY =
  "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";
export const TEST_ORGANIZATION_KEY =
  "4.rY01mZFXHOsBAg5Fq4gyXuklWfm6mQASm42DJpx05a+e2mmp+P5W6r54WU2hlREX0uoTxyP91bKKwickSPdCQQ58J45LXHdr9t2uzOYyjVzpzebFcdMw1eElR9W2DW8wEk9+mvtWvKwu7yTebzND+46y1nRMoFydi5zPVLSlJEf81qZZ4Uh1UUMLwXz+NRWfixnGXgq2wRq1bH0n3mqDhayiG4LJKgGdDjWXC8W8MMXDYx24SIJrJu9KiNEMprJE+XVF9nQVNijNAjlWBqkDpsfaWTUfeVLRLctfAqW1blsmIv4RQ91PupYJZDNc8nO9ZTF3TEVM+2KHoxzDJrLs2Q==";
export const TEST_ORGANIZATION_ID = "1bc9ac1e-f5aa-45f2-94bf-b181009709b8";

// Independent Node AES256-CBC/HMAC-SHA256 fixed-IV vectors, generated once.
// Organization key recovered from the upstream fixture with Node RSA-OAEP-SHA1.
export const organizationCipherFields = {
  name: "2.AAECAwQFBgcICQoLDA0ODw==|Iav9jGoAggL53CV88aHrIhBLxtdUs/KtBbAec6JiSOw=|cwxi1oQScdv9ga64u6jBkuXQze+P27Z3wUXnsYUjezU=",
  username:
    "2.AAECAwQFBgcICQoLDA0ODw==|V73n/2AYFDZW8UgQr10zT1/WfW8abX6Aer+zejEGFZU=|q/acz+7jFj4Sy1au56CFFp0Vxne2sclO83nQFZCqQlY=",
  password:
    "2.AAECAwQFBgcICQoLDA0ODw==|pw6WFZAfEqPbwkKGi1HTcxUfegCzBHbwznQebAubpWw=|bqGQEn1PVu9UY8y9G62vT02DMKit0f+woRxStmFQy/U=", // betterleaks:allow synthetic test vector
} as const;
export const customFieldCiphertexts = {
  duplicateName:
    "2.AAECAwQFBgcICQoLDA0ODw==|iB6uXoGP4ncOHS/xZwpJAw==|fbbRVr+gOTyHOIcQgNA9VacLUPaRQEtCY6oWsJUjRfw=",
  branch:
    "2.AAECAwQFBgcICQoLDA0ODw==|KYmpVjhmf1VRnnKD68QV3g==|ay3I+5la013OZz3tUTDl71Q8TBQOg4KCBsK6FVaSeAQ=",
  account:
    "2.AAECAwQFBgcICQoLDA0ODw==|a/eoRr+bEPZwRR4mJeb9oQ==|aCXyZEF4kqfdMX+jwUwnNVrD3uzkPrw4vjolawhDzv0=",
  boolean:
    "2.AAECAwQFBgcICQoLDA0ODw==|hJ6z6XnxqM/UTU5Osz78vg==|RXpmvR579fwex0KdJHnEAbyQzedLz1d4k4+3yJyAZKM=",
  linkedName:
    "2.AAECAwQFBgcICQoLDA0ODw==|31kNKoRDCPn9T6lu67Zfeg==|SK22l57aJzIjIUcvBoRvqga4V+BxAp+kCkQAbp6w4t0=",
} as const;
// The same plaintexts under the same user key with the fixed IV
// 0f0e0d0c0b0a09080706050403020100, as a Bitwarden save re-encrypts unchanged fields.
export const reencryptedCustomFieldCiphertexts = {
  duplicateName:
    "2.Dw4NDAsKCQgHBgUEAwIBAA==|WNwZyKYAkeZ/J0VPcZOwgg==|cSDzr5TecNxkUySV3HSzSucwllzj78RXBx/r6OHkmEU=",
  branch:
    "2.Dw4NDAsKCQgHBgUEAwIBAA==|jwkLPMKoKLLgBPMRztbziw==|8N8uquY1OLjq7UtFZ6jITZYkDuG/lpeglHwPTarHazg=",
  account:
    "2.Dw4NDAsKCQgHBgUEAwIBAA==|R7RJlJsK/8Ad6fvWc2J2Ww==|Cy62dVwh6H2HNNJRIzqa+YWyzTRFhmSbYNBfO13CBig=",
  boolean:
    "2.Dw4NDAsKCQgHBgUEAwIBAA==|fU8UAdR3ecnwPmOh0hsG1A==|FI1r5x8iBT9Qipik63ojxzW5NBnB/fEl7aaTTD5lVUE=",
  linkedName:
    "2.Dw4NDAsKCQgHBgUEAwIBAA==|/5wGKMNtLH7gAEjYYy6CFg==|bWOpzyxMWmBZbFi3mmKXxw3/2BOymf6yei/cGrWYY0k=",
} as const;
export const uriCiphertexts = {
  uri: "2.AAECAwQFBgcICQoLDA0ODw==|aCQDefY0N11l41vTeEbfKc2tYcLlaQ+oz+jaEuJc+dA1qhyIzqm3E2TiLp58JyXi|ZFHIsl/NBRbVqqNWczQn4fzNUoGu+N2A/upOBkiZ76Q=",
  checksum:
    "2.AAECAwQFBgcICQoLDA0ODw==|u8X3DFv5Ha2XUrnxMjGSmiyZRauTDsM0AkjJfspz1FahExlHfOiZv7Z5dBl7A6F8|2nXlJ3pgVoNHf0+TAeixRNTh4BZtfG8feafvHSmlX7o=",
  wrongChecksum:
    "2.AAECAwQFBgcICQoLDA0ODw==|VNsRO6s4lU+gJqwb1jVU6HkxkKscb8/+/HCcGZeMPOs=|ZBurW8nQVzrENMrvGkQV1nhYR6j/dSKEkyxi/U+bjYk=",
} as const;

// The login's TOTP key, `bitwardenTotpSecret` of ./totp, under the same user key and fixed
// IV, made the same way with Node AES/HMAC.
export const totpCiphertext =
  "2.AAECAwQFBgcICQoLDA0ODw==|+SFVjlSK4cwly2Buhe0BVPgKGjAr8ViArAJZ2bk57wI=|gh/68ypUSA4NFZyjNkmdRH+XVR5vPfx/WMpdhEYD12E=";

// Regex URI patterns and their checksums under the same user key and fixed IV, made the same
// way with Node AES/HMAC (the method reproduces `uriCiphertexts.uri` exactly). The second
// pattern backtracks catastrophically on a long run of "a" followed by another character.
export const regexUriCiphertexts = {
  // ^https://synthetic\.example\.test/login$
  exact: {
    uri: "2.AAECAwQFBgcICQoLDA0ODw==|1VMgxEGOT9s7x5rXK8+VOmyeYgRv2eu9nOY6dtFEKmYN4e02PEspBFgpjeCmV5KH|ubM9fB+C/jWHtSRqAS43/NM3kn6jfotBH9JGZsXpHyU=",
    checksum:
      "2.AAECAwQFBgcICQoLDA0ODw==|CrHzb3MBXdvm2o4sdeqGJTd2Bwl/Cuh0ffhm3hf42psCMRPyjglozgGBqnZHXD79|IQFGjn1CfkE3wDDm4glvXyTKCedNckyE571htcRIn+Q=",
  },
  // (a+)+$
  backtracking: {
    uri: "2.AAECAwQFBgcICQoLDA0ODw==|VWqdI9YG3ejbW8eqzdHSzQ==|1ycJPbbARFnCtXMqeLwu9rV7OyF0BQGUQBVDpnBRrbo=",
    checksum:
      "2.AAECAwQFBgcICQoLDA0ODw==|ceHBRDyGlcwOUY2qmTY0S6GOd9xbzuj6o4XjhSgMQ3twP3q2btDBSrdOiS1RAboY|QPEv1KSJ80DGZX98/5Z9k6HD2l5YjYN5Dy3rnJogai4=",
  },
} as const;

// Synthetic P-256 PKCS8 generated locally with Node, stored only in this test fixture.
// Its fixed encrypted fields were constructed with Node AES/HMAC independently of SDK.
export const fidoPrivateKey =
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgveEnqCTN3ltgBc+5Cqhc+VUoPIFmkuZNSfv1YBqg5F6hRANCAATmrsmnL8WlyQ4l1aAO8bOxRGqNazbjhU66rgf4Fg4YrMgaV22kOFxKRV4Ta4B1rgF3wCEiJYCrKrMNgDVkR6bd"; // betterleaks:allow synthetic test vector
export const fidoCredential = {
  credentialId:
    "2.AAECAwQFBgcICQoLDA0ODw==|i/4lAExtWvA3HXwRee05gAIQbOY/mzYp2nA9XDukeDg+CWWTevzX7j+dfHBHE2Da|aQCqncXolxtTq9DAmT7ngeb5f/JIxXx3l/VHwfa69Qs=",
  keyType:
    "2.AAECAwQFBgcICQoLDA0ODw==|nkFvyvg4a6Z1YUg3IriI2g==|VVt2WSQjrqU/tHItL4BuKnMGPbHNb/qFraDpu13Tt0E=",
  keyAlgorithm:
    "2.AAECAwQFBgcICQoLDA0ODw==|pKuu1AESkBmdHxOmMKl+dQ==|FwmpYZT4mCyaCXmF0mOWRL0nQSHXfqr+oNEIdzO4zgk=",
  keyCurve:
    "2.AAECAwQFBgcICQoLDA0ODw==|bCfigUGV9V3+mb5oyOnCCw==|ChJj2rtuz0j6UGno2mCzw75IAoa6Hclr3G7bCsSWTFs=",
  keyValue:
    "2.AAECAwQFBgcICQoLDA0ODw==|cTI7+T5RyWFGKsHpeLs3XTpNvCURpOcxkJSNsEaVcfUALmdK4EfD+2SOm01R2nllCU2OEIxO+RA7gJnbyzAYMwK5B/v8ccrQGvpj64ahML+bWWb+41B21fGb3NmETA3w5+dRJFLYyLAfBcmycUu2kSQUDor6eAihBfjGYxWe7u7pIvQpxYqMNqH3he3mDC6xDK5ITEETRgKEG7TPfhN68eZTF3vRDn000ALPvSE+5b8Mi/9gH4d1PgWfgkoHcpqy|T7CGOuNnnQUBmOtQ8n0emCXpTBOCNCaUqvOOB/vrUOs=",
  rpId: "2.AAECAwQFBgcICQoLDA0ODw==|DffW05FND2NRUwfNbvfn/tbTjtcIPN1WIcV7a5A6drY=|4JtEOSxJYc2EvIgVP/NVzFnve19hSpaeLmWid8XxwTw=",
  userHandle:
    "2.AAECAwQFBgcICQoLDA0ODw==|nJKv+zMOJoudSLfE82jFfkeErwEK/uy1n1Eup58sFZM=|kCVKB0s0Wuix1NJ/WnVCu4BGlbEknjst4b0wK7fcZYw=",
  userName:
    "2.AAECAwQFBgcICQoLDA0ODw==|fo5G0C/7LM/rnrk2qqRiNA==|NT2p2FQRWcAcOALhmPA+w/V5501NbbqLI0tbemcxVaQ=",
  counter:
    "2.AAECAwQFBgcICQoLDA0ODw==|AkUWjs3VL3hOsK+PEx9YIQ==|6N3JsuqGCqAVzAZCCODLveuPIE8POdgN5pcbLDU4pTg=",
  rpName:
    "2.AAECAwQFBgcICQoLDA0ODw==|kDvEHwtsQHflUQX0R4bwYA==|Yvp9u7qmE312SN9omhIwxPZyuWXyTz3SAn0Koui0qew=",
  userDisplayName:
    "2.AAECAwQFBgcICQoLDA0ODw==|PKbWzi8dnUunf2fWnmWkQw==|tc9JiCY0eAEqWmbix75H8enxI7zTfJbD8dqiRxvvzco=",
  discoverable:
    "2.AAECAwQFBgcICQoLDA0ODw==|hJ6z6XnxqM/UTU5Osz78vg==|RXpmvR579fwex0KdJHnEAbyQzedLz1d4k4+3yJyAZKM=",
  creationDate: "2024-01-30T17:55:36.150Z",
} as const;

// Additional account adapter: pinned SDK wraps the fixed blob wrapping key for V2.
// This outer key-wrapper is SDK-generated; the payload/envelope/plaintext remain the
// independent recorded upstream sealed-blob vector, never encrypted in the test.
export const v2WrappedBlobKey =
  "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEULFmQoUOmnvQ/mZY+Y6N/fGhBVgY7jUVegC0JcO/eYye0l1SGpQ5UepnPXgfWFBNj4Avp/lA7QQ58sX+diATSwWF6h1d2am9DRW0ZckhR2EL2ip3anyczeiUhFXykgUa/Hh/Q1LaJrGX2gPI7NzK+m5xZN6RrKpCVzQ92K6OIg==";
