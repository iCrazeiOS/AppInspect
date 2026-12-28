/**
 * Large answers to the window as JSON texts, which it has several times sooner than the objects: those
 * are copied value by value on their way through the preload script. Others get their turn while they
 * are written.
 */

import type { SectionData } from "../../shared/ipc-types";
import { splitJson } from "../../shared/json";
import { runStepsInSlices, type Steps, yieldToEventLoop } from "../util/steps";

function* collect(texts: Iterable<string>): Steps<string[]> {
	const collected: string[] = [];
	for (const text of texts) {
		collected.push(text);
		yield;
	}
	return collected;
}

/** Texts that the window puts together with `joinJson`. */
export function writeJson(value: unknown): Promise<string[]> {
	return runStepsInSlices(collect(splitJson(value)));
}

let answered: Promise<void> = Promise.resolve();

/**
 * `writeJson` for a section. The deferred scan can add strings to one while it is written, which does no
 * harm: the window is sent those as well.
 */
export function writeSection(section: SectionData): Promise<string[]> {
	const texts = writeJson(section);
	// A turn later, they are on their way to the window
	answered = Promise.allSettled([answered, texts]).then(() => yieldToEventLoop());
	return texts;
}

/**
 * Wait until the window was sent every section it has asked for. News that makes it load sections again
 * has to come after those, or it would keep the outdated ones.
 */
export function sectionsAnswered(): Promise<void> {
	return answered;
}
