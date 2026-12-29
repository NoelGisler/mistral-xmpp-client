export const MESSAGE_PADDING_LENGTHS = [1024, 2048, 4096, 8192, 16384] as const;
export const MAIL_PADDING_LENGTHS = [2048, 4096, 8192, 16384] as const;
export const SMALL_PADDING_LENGTHS = [512, 1024, 2048, 4096, 8192, 16384] as const;

export function nextPaddedLength(
  length: number,
  buckets: readonly number[] = MESSAGE_PADDING_LENGTHS,
): number {
  assertLength(length);
  if (buckets.length === 0 || buckets.some((bucket, index) =>
    !Number.isSafeInteger(bucket) || bucket <= 0 || (index > 0 && bucket <= buckets[index - 1]),
  )) {
    throw new Error("Ungültige Padding-Stufen.");
  }
  const bucket = buckets.find((candidate) => length <= candidate);
  if (bucket !== undefined) return bucket;
  const largest = buckets[buckets.length - 1];
  return Math.ceil(length / largest) * largest;
}

export function padSpaces(data: Uint8Array, targetLength?: number, buckets?: readonly number[]): Uint8Array {
  const length = targetLength ?? nextPaddedLength(data.length, buckets);
  if (length < data.length) throw new Error("Padding würde Daten abschneiden.");
  const result = new Uint8Array(length);
  result.set(data);
  result.fill(0x20, data.length);
  return result;
}

export function trimSpaces(data: Uint8Array): Uint8Array {
  let end = data.length;
  while (end > 0 && data[end - 1] === 0x20) end -= 1;
  return data.slice(0, end);
}

export function paddedFileLength(length: number): number {
  assertLength(length);
  if (length < 1024) return 1024;
  const exponent = Math.floor(Math.log2(length));
  const shift = Math.floor(Math.log2(exponent)) + 1;
  const multiple = 2 ** (exponent - shift);
  return Math.ceil(length / multiple) * multiple;
}

export function padFile(data: Uint8Array, targetLength = paddedFileLength(data.length)): Uint8Array {
  if (targetLength < data.length) throw new Error("File-Padding würde Daten abschneiden.");
  const result = new Uint8Array(targetLength);
  result.set(data);
  return result;
}

export function trimFile(data: Uint8Array, originalLength: number): Uint8Array {
  assertLength(originalLength);
  if (data.length < originalLength) throw new Error("Gepaddete Datei ist kürzer als die Originaldatei.");
  return data.slice(0, originalLength);
}

function assertLength(length: number): void {
  if (!Number.isSafeInteger(length) || length < 0) throw new Error("Ungültige Länge.");
}
