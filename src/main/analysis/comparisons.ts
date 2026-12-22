/**
 * Comparisons run for the GUI, at most one per open file.
 *
 * The other file is an open one where possible. Any other is analysed in a session of its own, kept
 * so that swapping the sides is quick, until its comparison is closed or moves to another file.
 */

import type { VersionDiff } from "../../shared/diff";
import { diffSessions } from "./diff-session";
import { AnalysisSession } from "./session";

type Progress = (phase: string, percent: number) => void;

export interface ComparisonRequest {
	/** The open file the comparison belongs to. */
	sessionId: string;
	/** Path of the file to compare it with. */
	otherPath: string;
	isOtherNewer: boolean;
}

interface BackgroundFile {
	path: string;
	session: AnalysisSession;
	analysis: Promise<unknown>;
	/** Follows the latest request waiting for the analysis. */
	report: Progress;
}

class SupersededError extends Error {}

export class Comparisons {
	private readonly background = new Map<string, BackgroundFile>();
	private readonly latest = new Map<string, ComparisonRequest>();
	/** Sessions being read, by request. */
	private readonly reading = new Map<ComparisonRequest, AnalysisSession[]>();
	/** Sessions to dispose of once nothing reads them. */
	private readonly closing = new Set<AnalysisSession>();

	constructor(private readonly findOpen: (path: string) => AnalysisSession | undefined) {}

	/** Compare two files. Null when a later request for the same open file, or `close`, made this one moot. */
	async compare(request: ComparisonRequest, progress: Progress): Promise<VersionDiff | null> {
		const { sessionId, otherPath, isOtherNewer } = request;
		this.latest.set(sessionId, request);
		const isCurrent = () => this.latest.get(sessionId) === request;
		const checkCurrent = () => {
			if (!isCurrent()) throw new SupersededError();
		};
		const used: AnalysisSession[] = [];
		this.reading.set(request, used);
		try {
			const own = this.findOpen(sessionId);
			if (!own?.getResult()) throw new Error("This file has to be analysed before it can be compared");
			used.push(own);

			let other = this.findOpen(otherPath);
			if (other?.getResult()) {
				this.closeBackground(sessionId);
				used.push(other);
			} else {
				const file = this.openBackground(sessionId, otherPath, (phase, percent) => {
					if (isCurrent()) progress(phase, percent);
				});
				other = file.session;
				used.push(other);
				await file.analysis;
			}
			checkCurrent();

			const [old, next] = isOtherNewer ? [own, other] : [other, own];
			const diff = await diffSessions(old, next, {}, (phase, percent) => {
				// Throwing is what stops the comparison
				checkCurrent();
				progress(phase, percent);
			});
			checkCurrent();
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
	}

	/** Dispose of a session, after any comparison still reading it. */
	disposeWhenIdle(session: AnalysisSession): void {
		if ([...this.reading.values()].some((used) => used.includes(session))) {
			this.closing.add(session);
			return;
		}
		this.closing.delete(session);
		session.dispose();
	}

	/** Every session comparisons keep or read, some of which may be those of open files. */
	getSessions(): AnalysisSession[] {
		return [...[...this.background.values()].map((file) => file.session), ...[...this.reading.values()].flat()];
	}

	private openBackground(sessionId: string, path: string, report: Progress): BackgroundFile {
		const existing = this.background.get(sessionId);
		if (existing?.path === path) {
			existing.report = report;
			return existing;
		}
		this.closeBackground(sessionId);
		const session = new AnalysisSession();
		const file: BackgroundFile = { path, session, report, analysis: Promise.resolve() };
		file.analysis = session.analyseFile(path, (phase, percent) => file.report(phase, percent));
		this.background.set(sessionId, file);
		// A failure is reported by whoever awaits the analysis; the next request tries again
		file.analysis.catch(() => {
			if (this.background.get(sessionId) === file) this.closeBackground(sessionId);
		});
		return file;
	}

	private closeBackground(sessionId: string): void {
		const file = this.background.get(sessionId);
		if (!file) return;
		this.background.delete(sessionId);
		this.disposeWhenIdle(file.session);
	}
}
