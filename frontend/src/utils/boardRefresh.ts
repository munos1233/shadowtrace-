export const BOARD_REFRESH_EVENT = "soc:board-refreshed";

export function markBoardRefreshed() {
  window.dispatchEvent(new Event(BOARD_REFRESH_EVENT));
}
