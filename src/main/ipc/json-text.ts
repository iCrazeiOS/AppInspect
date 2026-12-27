/**
 * Large answers to the window as JSON text, which it has several times sooner than the objects: those
 * are copied value by value on their way through the preload script. Others get their turn while the text
 * is written.
 */

import type { CrossBinarySearchResult, SectionData } from "../../shared/ipc-types";
import { jsonChunks } from "../../shared/json";
import { runStepsInSlices, type Steps, yieldToEventLoop } from "../util/steps";

function* collect(chunks: Iterable<string>): Steps<string[]> {
	const collected: string[] = [];
	for (const chunk of chunks) {
		collected.push(chunk);
		yield;
	}
	return collected;
}

let answered: Promise<void> = Promise.resolve();

/**
 * The text of a section. The deferred scan can add strings to one while it is written, which does no
 * harm: the window is sent those as well.
 */
export async function writeSection(section: SectionData): Promise<string> {
	const chunks = runStepsInSlices(collect(jsonChunks(section, false)));
	// A turn later, the text is on its way to the window
	answered = Promise.allSettled([answered, chunks]).then(yieldToEventLoop);
	return (await chunks).join("");
}

/**
 * Wait until the window was sent every section it has asked for. News that makes it load sections again
 * has to come after those, or it would keep the outdated ones.
 */
export function sectionsAnswered(): Promise<void> {
	return answered;
}

const RESULTS_PER_TEXT = 500;

function* searchResultTexts(results: readonly CrossBinarySearchResult[]): Generator<string> {
	for (let i = 0; i < results.length; i += RESULTS_PER_TEXT) {
		yield JSON.stringify(results.slice(i, i + RESULTS_PER_TEXT));
	}
}

/** Search results as the texts of several arrays, since there can be too many for a single string. */
export function writeSearchResults(results: readonly CrossBinarySearchResult[]): Promise<string[]> {
	return runStepsInSlices(collect(searchResultTexts(results)));
}
