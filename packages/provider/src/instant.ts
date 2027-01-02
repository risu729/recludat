/** The instant of a date that exists, such as no February 29 outside a leap year. */
export function instantOf(text: string): Temporal.Instant | undefined {
  try {
    return Temporal.Instant.from(text);
  } catch {
    return undefined;
  }
}

const serverDate = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u;

/** The instant of a server's zoned date. Other text gives `undefined`, even if Temporal reads it. */
export function serverInstant(text: string): Temporal.Instant | undefined {
  return serverDate.test(text) ? instantOf(text) : undefined;
}
