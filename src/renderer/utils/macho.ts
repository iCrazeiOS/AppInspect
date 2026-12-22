/** Shared Mach-O decoding constants and helpers. */

import {
	CPU_SUBTYPE_ARM64_V8,
	CPU_SUBTYPE_ARM64E,
	CPU_SUBTYPE_ARM64E_X1,
	CPU_SUBTYPE_X86_64_H,
	CPU_TYPE_ARM,
	CPU_TYPE_ARM64,
	CPU_TYPE_ARM64_32,
	CPU_TYPE_X86,
	CPU_TYPE_X86_64
} from "../../shared/arch";

export { decodeFileType, decodePlatform } from "../../shared/macho";

export const CPU_TYPE_NAMES: Record<number, string> = {
	[CPU_TYPE_X86]: "x86",
	[CPU_TYPE_ARM]: "ARM",
	[CPU_TYPE_X86_64]: "x86_64",
	[CPU_TYPE_ARM64]: "ARM64",
	[CPU_TYPE_ARM64_32]: "ARM64_32"
};

/** Returns true if the platform is macOS or Mac Catalyst */
export function isMacOSPlatform(platform: number): boolean {
	return platform === 1 || platform === 6;
}

export function decodeCpuType(cputype: number): string {
	return CPU_TYPE_NAMES[cputype] ?? `Unknown (${cputype})`;
}

/** Returns a human-readable name for a CPU subtype, or null if unknown. */
export function cpuSubtypeName(cputype: number, cpusubtype: number): string | null {
	const sub = cpusubtype & 0x00ffffff;
	if (cputype === CPU_TYPE_ARM) {
		// ARM
		if (sub === 6) return "ARMv6";
		if (sub === 9) return "ARMv7";
		if (sub === 11) return "ARMv7s";
		if (sub === 12) return "ARMv7k";
	}
	if (cputype === CPU_TYPE_ARM64) {
		// ARM64
		if (sub === CPU_SUBTYPE_ARM64_V8) return "ARM64v8";
		if (sub === CPU_SUBTYPE_ARM64E) return "ARM64e";
		if (sub === CPU_SUBTYPE_ARM64E_X1) return "ARM64e.x1";
	}
	if (cputype === CPU_TYPE_ARM64_32) {
		// ARM64_32
		if (sub === CPU_SUBTYPE_ARM64_V8) return "ARM64_32v8";
	}
	if (cputype === CPU_TYPE_X86_64) {
		// x86_64
		if (sub === CPU_SUBTYPE_X86_64_H) return "x86_64 (Haswell)";
	}
	return null;
}

export function hexStr(n: number): string {
	return `0x${n.toString(16).toUpperCase().padStart(8, "0")}`;
}
