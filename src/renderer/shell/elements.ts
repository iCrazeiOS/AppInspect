/** Elements of the page that several parts of the shell use. */

export const $ = <T extends HTMLElement>(selector: string): T => document.querySelector(selector) as T;

export const tabContent = $<HTMLDivElement>("#tab-content");
export const sidebarFooter = $<HTMLDivElement>("#sidebar-footer");
export const tabButtons = document.querySelectorAll<HTMLButtonElement>(".tab-btn");
export const tabPanels = document.querySelectorAll<HTMLDivElement>(".tab-panel");
