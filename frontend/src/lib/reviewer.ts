// The reviewer name sent with each gate decision, remembered in this browser when storage is allowed.

import { useCallback, useState } from "react";

const KEY = "guardian.reviewer";

function stored(): string {
  try {
    return localStorage.getItem(KEY) ?? "";
  } catch {
    // Storage blocked (private window, embedded page): start empty.
    return "";
  }
}

export function useReviewer(): [string, (v: string) => void] {
  const [name, setName] = useState(stored);
  const set = useCallback((v: string) => {
    setName(v);
    try {
      localStorage.setItem(KEY, v);
    } catch {
      // Not remembered; the name still goes with this page's decisions.
    }
  }, []);
  return [name, set];
}
