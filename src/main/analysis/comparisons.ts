/**
 * Comparisons run for the GUI, at most one per open file.
 *
 * Files are compared as they are now. What an open file's tab has read is used where possible. A file
 * that is not open, or changed since it was, is analysed in a session of its own, kept so that swapping
 * the sides is quick, until it changes or its comparison is closed or moves to another file.
 */

import type { VersionDiff } from "../../shared/diff";
import { fingerprint } from "../util/fingerprint";
import { diffSessions } from "./diff-session";
import { AnalysisSession } from "./session";

type Progress = (phase: string, percent: number) => void;

export interface ComparisonRequest {
	/** The open file the comparison belongs to. */
	sessionId: string;
	/** Files to compare: usually that one with another, or two binaries of a folder. */
	oldPath: string;
	newPath: string;
}

interface BackgroundFile {
	/** Of the file as it was before it was read. */
	fingerprint: string | null;
	session: AnalysisSession;
	analysis: Promise<unknown>;
	/** Follows the latest request waiting for the analysis. */
	report: Progress;
}

class SupersededError extends Error {}

/** Whether a session has just these images open. Always, unless both it and `images` are of a dyld_shared_cache. */
function hasImages(session: AnalysisSession, images: readonly string[]): boolean {
	const own = session.getImages();
	return own.length === 0 || images.length === 0 || own.join("\0") === images.join("\0");
}

export class Comparisons {
	/** By open file they are compared with or stand in for, then by path. */
	private readonly background = new Map<string, Map<string, BackgroundFile>>();
	/** Fingerprints of open files, from before they were read. */
	private readonly opened = new WeakMap<AnalysisSession, Promise<string | null>>();
	private readonly latest = new Map<string, ComparisonRequest>();
	/** Sessions being read, by request. */
	private readonly reading = new Map<ComparisonRequest, AnalysisSession[]>();
	/** Sessions to dispose of once nothing reads them. */
	private readonly closing = new Set<AnalysisSession>();

	constructor(private readonly findOpen: (path: string) => AnalysisSession | undefined) {}

	/** Remember the state of a file about to be opened, to notice when it changes. */
	noteOpening(session: AnalysisSession, path: string): void {
		this.opened.set(session, fingerprint(path));
	}

	/** Compare two files. Null when a later request for the same open file, or `close`, made this one moot. */
	async compare(request: ComparisonRequest, progress: Progress): Promise<VersionDiff | null> {
		const { sessionId, oldPath, newPath } = request;
		this.latest.set(sessionId, request);
		const isCurrent = () => this.latest.get(sessionId) === request;
		const checkCurrent = () => {
			if (!isCurrent()) throw new SupersededError();
		};
		const used: AnalysisSession[] = [];
		this.reading.set(request, used);
		try {
			// Held from the start: a tab may be closed while its file is looked at
			const open = new Map<string, AnalysisSession>();
			for (const path of [oldPath, newPath]) {
				const session = this.findOpen(path);
				if (!session?.getResult()) continue;
				open.set(path, session);
				used.push(session);
			}
			if (!this.findOpen(sessionId)?.getResult())
				throw new Error("This file has to be analysed before it can be compared");

			// Of a dyld_shared_cache: what the tab shows is looked for in the one it is compared with too
			const images = this.findOpen(sessionId)!.getImages();
			const files = await Promise.all(
				[...new Set([oldPath, newPath])].map(async (path) => {
					const session = open.get(path);
					const current = await fingerprint(path);
					// One that is gone has nothing newer to read
					const hasChanged = !!session && current !== null && current !== (await this.opened.get(session));
					const isUsable = session && !hasChanged && hasImages(session, images);
					return { path, current, hasChanged, session: isUsable ? session : undefined };
				})
			);
			checkCurrent();

			const inBackground = files.filter((file) => !file.session).map((file) => file.path);
			for (const path of [...(this.background.get(sessionId)?.keys() ?? [])]) {
				if (!inBackground.includes(path)) this.closeBackground(sessionId, path);
			}
			const sessions = new Map<string, AnalysisSession>();
			for (const { path, current, session } of files) {
				if (session) {
					sessions.set(path, session);
					continue;
				}
				const names = images.length > 0 ? images : (open.get(path)?.getImages() ?? []);
				const file = this.openBackground(sessionId, path, current, names, (phase, percent) => {
					if (isCurrent()) progress(phase, percent);
				});
				sessions.set(path, file.session);
				used.push(file.session);
				await file.analysis;
				checkCurrent();
			}

			const [old, next] = [sessions.get(oldPath)!, sessions.get(newPath)!];
			const diff = await diffSessions(old, next, {}, (phase, percent) => {
				// Throwing is what stops the comparison
				checkCurrent();
				progress(phase, percent);
			});
			checkCurrent();
			const isStale = (path: string) => files.some((file) => file.path === path && file.hasChanged);
			if (isStale(oldPath)) diff.old.hasChangedSinceOpened = true;
			if (isStale(newPath)) diff.new.hasChangedSinceOpened = true;
			return diff;
		} catch (err) {
			if (!isCurrent()) return null;
			throw err;
		} finally {
			this.reading.delete(request);
			for (const session of this.closing) this.disposeWhenIdle(session);
		}
	}

	/** Stop an open file's comparison and let go of the file it was compared with. */
	close(sessionId: string): void {
		this.latest.delete(sessionId);
		this.closeBackground(sessionId);
		for (const session of this.closing) this.disposeWhenIdle(session);
	}

	/** Stop every comparison and let go of every file kept for one. */
	disposeAll(): void {
		for (const sessionId of new Set([...this.latest.keys(), ...this.background.keys()])) this.close(sessionId);
	}

	/** Dispose of an open file's session, after any comparison that still needs it. */
	disposeWhenIdle(session: AnalysisSession): void {
		const isNeeded = [...this.reading].some(
			([request, used]) => this.latest.get(request.sessionId) === request && used.includes(session)
		);
		if (isNeeded) {
			this.closing.add(session);
			return;
		}
		this.closing.delete(session);
		session.dispose();
	}

	/** Every session comparisons keep or read, some of which may be those of open files. */
	getSessions(): AnalysisSession[] {
		const background = [...this.background.values()].flatMap((files) => [...files.values()]);
		return [...background.map((file) => file.session), ...[...this.reading.values()].flat()];
	}

	private openBackground(
		sessionId: string,
		path: string,
		current: string | null,
		images: readonly string[],
		report: Progress
	): BackgroundFile {
		const existing = this.background.get(sessionId)?.get(path);
		if (existing && (current === null || existing.fingerprint === current)) {
			existing.report = report;
			return existing;
		}
		this.closeBackground(sessionId, path);
		const session = new AnalysisSession();
		session.setImages(images, { isLenient: true });
		const file: BackgroundFile = { fingerprint: current, session, report, analysis: Promise.resolve() };
		file.analysis = session.analyseFile(path, (phase, percent) => file.report(phase, percent));
		const files = this.background.get(sessionId) ?? new Map<string, BackgroundFile>();
		this.background.set(sessionId, files.set(path, file));
		// A failure is reported by whoever awaits the analysis; the next request tries again
		file.analysis.catch(() => {
			if (this.background.get(sessionId)?.get(path) === file) this.closeBackground(sessionId, path);
		});
		return file;
	}

	/** Let go of one file read for a comparison, or of all of them. */
	private closeBackground(sessionId: string, path?: string): void {
		const files = this.background.get(sessionId);
		if (!files) return;
		for (const [key, file] of [...files]) {
			if (path !== undefined && key !== path) continue;
			files.delete(key);
			// Whatever still reads it has been given up
			file.session.dispose();
		}
		if (files.size === 0) this.background.delete(sessionId);
	}
}
