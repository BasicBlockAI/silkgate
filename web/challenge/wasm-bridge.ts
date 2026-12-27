/**
 * Opaque handle-table reflection bridge and `#![no_std]` WebAssembly 64-byte telemetry sealer.
 *
 * All browser property names, GLSL shaders, worker probe scripts, pointer trajectory kinematics,
 * and telemetry packing stay strictly inside WASM.
 */

import type { ChallengeBoot, CheckboxPhysicalSample, WasmProbeExports } from "./types";

export interface WasmProbeSealer {
  (challenge: ChallengeBoot, checkboxSample: CheckboxPhysicalSample | null): Promise<string>;
  reset(): void;
  move(clientX: number, clientY: number): void;
}

export async function createWasmProbeSealer(
  wasmBase64: string,
  layoutContainer: HTMLElement,
): Promise<WasmProbeSealer> {
  const utf8Decoder = new TextDecoder();
  const utf8Encoder = new TextEncoder();
  const hostHandles: unknown[] = [null, globalThis, layoutContainer];

  let wasmMemory: WebAssembly.Memory | null = null;
  let workerBlob: Blob | null = null;
  let workerReplyText = "";
  let sealedProofHex = "";

  const sliceMemory = (bytePtr: number, byteLen: number): Uint8Array<ArrayBuffer> =>
    new Uint8Array((wasmMemory as WebAssembly.Memory).buffer, bytePtr, byteLen);

  const readUtf8 = (bytePtr: number, byteLen: number): string =>
    utf8Decoder.decode(sliceMemory(bytePtr, byteLen));

  const writeUtf8 = (text: string, destPtr: number, maxBytes: number): number =>
    utf8Encoder.encodeInto(text, sliceMemory(destPtr, maxBytes)).written || 0;

  const storeHandle = (value: unknown): number =>
    value == null ? 0 : hostHandles.push(value) - 1;

  const guardHostCall = (operation: () => number | void): number => {
    try {
      return operation() || 0;
    } catch {
      return 0;
    }
  };

  const invokeMethod = (
    targetHandle: number,
    methodPtr: number,
    methodLen: number,
    callArgs: unknown[],
  ): number =>
    guardHostCall(() =>
      storeHandle(
        (hostHandles[targetHandle] as Record<string, (...args: unknown[]) => unknown>)[
          readUtf8(methodPtr, methodLen)
        ](...callArgs),
      ),
    );

  const wasmImports = {
    sg: {
      a: (objectHandle: number, propPtr: number, propLen: number): number =>
        guardHostCall(() =>
          storeHandle(
            (hostHandles[objectHandle] as Record<string, unknown>)[readUtf8(propPtr, propLen)],
          ),
        ),
      b: (objectHandle: number, propPtr: number, propLen: number): number =>
        guardHostCall(() =>
          Object.hasOwn(hostHandles[objectHandle] as object, readUtf8(propPtr, propLen)) ? 1 : 0,
        ),
      c: (objectHandle: number, propPtr: number, propLen: number): number =>
        guardHostCall(() =>
          storeHandle(
            Object.getOwnPropertyDescriptor(
              hostHandles[objectHandle],
              readUtf8(propPtr, propLen),
            )?.get,
          ),
        ),
      d: (
        objectHandle: number,
        keyPtr: number,
        keyLen: number,
        valuePtr: number,
        valueLen: number,
      ): void => {
        guardHostCall(() => {
          (hostHandles[objectHandle] as Record<string, unknown>)[readUtf8(keyPtr, keyLen)] =
            readUtf8(valuePtr, valueLen);
        });
      },
      e: (
        targetHandle: number,
        methodPtr: number,
        methodLen: number,
        mode: number,
        extra: number,
        first: number,
        second: number,
      ): number =>
        invokeMethod(
          targetHandle,
          methodPtr,
          methodLen,
          mode === 0
            ? []
            : mode === 1
              ? [readUtf8(first, second)]
              : mode === 2
                ? [hostHandles[first]]
                : mode === 3
                  ? [first]
                  : mode === 4
                    ? [first, second]
                    : mode === 5
                      ? [hostHandles[first], hostHandles[second]]
                      : [hostHandles[extra], readUtf8(first, second)],
        ),
      f: (valueHandle: number, destPtr: number, maxBytes: number): number =>
        writeUtf8(String(hostHandles[valueHandle] ?? ""), destPtr, maxBytes),
      g: (valueHandle: number): number => Number(hostHandles[valueHandle]) || 0,
      h: (valueHandle: number): number => (hostHandles[valueHandle] ? 1 : 0),
      i: (
        propPtr: number,
        propLen: number,
        sinkHandle: number,
        fnPtr: number,
        fnLen: number,
      ): number => {
        let triggered = 0;
        invokeMethod(sinkHandle, fnPtr, fnLen, [
          Object.defineProperty(new Error(), readUtf8(propPtr, propLen), {
            get: () => ((triggered = 1), ""),
          }),
        ]);
        return triggered;
      },
      j: (glHandle: number, attrLocation: number, rgbaOutPtr: number): number =>
        guardHostCall(() => {
          const gl = hostHandles[glHandle] as WebGLRenderingContext;
          gl.viewport(0, 0, 4, 4);
          gl.bindBuffer(0x8892, gl.createBuffer());
          gl.bufferData(0x8892, new Int8Array([-1, -1, 1, -1, -1, 1, 1, 1]), 0x88e4);
          gl.vertexAttribPointer(attrLocation, 2, 0x1400, false, 0, 0);
          gl.drawArrays(5, 0, 4);
          gl.readPixels(0, 0, 4, 4, 0x1908, 0x1401, sliceMemory(rgbaOutPtr, 64));
          return 1;
        }),
      k: (scriptPtr: number, scriptLen: number): void => {
        guardHostCall(() => {
          workerBlob = new Blob([sliceMemory(scriptPtr, scriptLen)]);
        });
      },
      l: (destPtr: number, maxBytes: number): number => {
        const written = writeUtf8(workerReplyText, destPtr, maxBytes);
        workerReplyText = "";
        return written;
      },
      m: (hexPtr: number, hexLen: number): void => {
        sealedProofHex = readUtf8(hexPtr, hexLen);
      },
    },
  };

  const wasmBinary = Uint8Array.from(atob(wasmBase64), (ch) => ch.charCodeAt(0));
  const wasmExports = (await WebAssembly.instantiate(wasmBinary, wasmImports)).instance
    .exports as unknown as WasmProbeExports;
  wasmMemory = wasmExports.memory;

  const seal = async (
    challenge: ChallengeBoot,
    checkboxSample: CheckboxPhysicalSample | null,
  ): Promise<string> => {
    sealedProofHex = "";
    wasmExports.w();
    if (workerBlob) {
      const currentBlob = workerBlob;
      workerBlob = null;
      try {
        workerReplyText = await new Promise<string>((resolve) => {
          const blobUrl = URL.createObjectURL(currentBlob);
          const worker = new Worker(blobUrl);
          const finish = (reply = ""): void => {
            clearTimeout(timeoutId);
            worker.terminate();
            URL.revokeObjectURL(blobUrl);
            resolve(reply);
          };
          const timeoutId = setTimeout(finish, 150);
          worker.onmessage = (event: MessageEvent<string>) => finish(event.data);
          worker.onerror = () => finish();
          worker.postMessage(0);
        });
      } catch {}
    }

    const vmHeaderWords = [
      challenge.map_hex,
      challenge.prog_lo_hex,
      challenge.prog_hi_hex,
      challenge.nonce_hex,
      challenge.mask_hex,
    ].map((hexWord) => BigInt(`0x${hexWord}`)) as [bigint, bigint, bigint, bigint, bigint];

    if (checkboxSample) wasmExports.t(...checkboxSample);
    wasmExports.s(...vmHeaderWords);
    hostHandles.length = 3;
    return sealedProofHex;
  };

  return Object.assign(seal, {
    reset: (): void => wasmExports.r(),
    move: (clientX: number, clientY: number): void =>
      wasmExports.m((clientX * 16) | 0, (clientY * 16) | 0),
  });
}
