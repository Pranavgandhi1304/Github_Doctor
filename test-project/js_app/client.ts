// Intentionally vulnerable TypeScript client code for Code Doctor evaluation.

export function renderComment(container: HTMLElement, userComment: string): void {
  // Bug 7: DOM XSS via innerHTML
  container.innerHTML = userComment;
}
