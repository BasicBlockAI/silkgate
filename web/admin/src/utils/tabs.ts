/** Horizontal tabs use automatic activation. Keep focus inside this tab list. */
export function navigateTabs(event: KeyboardEvent) {
  if (event.altKey || event.ctrlKey || event.metaKey) return;
  const list = event.currentTarget as HTMLElement;
  const tabs = Array.from(list.querySelectorAll<HTMLButtonElement>('[role="tab"]:enabled'));
  const index = tabs.findIndex((tab) => tab === event.target);
  if (index < 0) return;
  let next: number;
  switch (event.key) {
    case "ArrowLeft":
      next = (index + tabs.length - 1) % tabs.length;
      break;
    case "ArrowRight":
      next = (index + 1) % tabs.length;
      break;
    case "Home":
      next = 0;
      break;
    case "End":
      next = tabs.length - 1;
      break;
    default:
      return;
  }
  event.preventDefault();
  tabs[next].focus();
  tabs[next].click();
}
