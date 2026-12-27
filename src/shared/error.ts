/** What to tell the user about something that was thrown. */
export function errorMessage(err: unknown): string {
	return err instanceof Error ? err.message : String(err);
}
