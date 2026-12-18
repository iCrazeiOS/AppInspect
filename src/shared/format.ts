/** Human-readable byte count (B / KB / MB / GB, one decimal). */
export function formatSize(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	const units = ["KB", "MB", "GB"];
	let value = bytes / 1024;
	let unit = 0;
	// Step up on the rounded value so 1048575 B reads "1.0 MB", not "1024.0 KB"
	while (unit < units.length - 1 && Number(value.toFixed(1)) >= 1024) {
		value /= 1024;
		unit++;
	}
	return `${value.toFixed(1)} ${units[unit]}`;
}

/** Singular noun when `count` is 1, plural otherwise. */
export function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
	return count === 1 ? singular : pluralForm;
}

/** Locale-formatted count with a correctly inflected noun, e.g. "1 file" / "2 files". */
export function formatCount(count: number, singular: string, pluralForm?: string): string {
	return `${count.toLocaleString()} ${plural(count, singular, pluralForm)}`;
}
