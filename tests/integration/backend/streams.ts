// The bytes of the most recently active connections: what the capture keeps.
// A connection is kept by when it last received, not when it opened, so a
// pooled one the gateway reuses is still there right after a request on it.

export const KEPT_STREAMS = 256;
export const KEPT_BYTES = 1 << 20;

export class Streams {
  // A Set keeps insertion order: the first is the least recently active.
  private readonly kept = new Set<Buffer[]>();
  private readonly sizes = new WeakMap<Buffer[], number>();
  private readonly maxStreams: number;
  private readonly maxBytes: number;

  constructor(maxStreams = KEPT_STREAMS, maxBytes = KEPT_BYTES) {
    this.maxStreams = maxStreams;
    this.maxBytes = maxBytes;
  }

  /** A new connection. */
  open(): Buffer[] {
    const stream: Buffer[] = [];
    this.touch(stream);
    return stream;
  }

  /** `chunk` arrived on `stream`, which may have been dropped meanwhile. */
  receive(stream: Buffer[], chunk: Buffer): void {
    stream.push(chunk);
    let size = (this.sizes.get(stream) ?? 0) + chunk.length;
    while (size > this.maxBytes) size -= stream.shift()!.length;
    this.sizes.set(stream, size);
    this.touch(stream);
  }

  /** One string per kept connection, each character one byte (latin1). */
  latin1(): string[] {
    return [...this.kept].map((s) => Buffer.concat(s).toString("latin1"));
  }

  private touch(stream: Buffer[]): void {
    this.kept.delete(stream);
    this.kept.add(stream);
    if (this.kept.size > this.maxStreams) {
      const [oldest] = this.kept;
      this.kept.delete(oldest!);
    }
  }
}
