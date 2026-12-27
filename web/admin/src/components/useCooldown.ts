import { useEffect, useRef, useState } from "preact/hooks";

export function useCooldown() {
  const [remaining, setRemaining] = useState(0);
  const deadline = useRef(0);
  const coolingDown = remaining > 0;

  useEffect(() => {
    if (!coolingDown) return;
    const timer = setInterval(() => {
      setRemaining(Math.max(0, Math.ceil((deadline.current - Date.now()) / 1000)));
    }, 500);
    return () => clearInterval(timer);
  }, [coolingDown]);

  function startCooldown(seconds: number) {
    deadline.current = Date.now() + seconds * 1000;
    setRemaining(seconds);
  }

  return { remaining, coolingDown, startCooldown };
}
