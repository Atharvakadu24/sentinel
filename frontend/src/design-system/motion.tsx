import { useEffect, useRef, useState, type ReactNode } from "react";
import { animate, motion, useReducedMotion } from "framer-motion";

export const DURATION_FAST = 0.12;
export const DURATION_BASE = 0.2;
export const DURATION_SLOW = 0.4;

export const EASE_STANDARD: [number, number, number, number] = [0.2, 0, 0, 1];
export const EASE_EMPHASIZED: [number, number, number, number] = [0.16, 1, 0.3, 1];

export const SPRING_LAYOUT = {
  type: "spring" as const,
  stiffness: 380,
  damping: 32,
};

export function PageTransition({ children }: { children: ReactNode }) {
  const reduce = useReducedMotion();
  return (
    <motion.div
      initial={reduce ? { opacity: 0 } : { opacity: 0, y: 8 }}
      animate={reduce ? { opacity: 1 } : { opacity: 1, y: 0 }}
      transition={{ duration: DURATION_BASE, ease: EASE_STANDARD }}
    >
      {children}
    </motion.div>
  );
}

export function StaggerItem({
  index,
  children,
  className,
}: {
  index: number;
  children: ReactNode;
  className?: string;
}) {
  const reduce = useReducedMotion();
  if (reduce || index >= 10) {
    return <div className={className}>{children}</div>;
  }
  return (
    <motion.div
      className={className}
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{
        duration: DURATION_BASE,
        delay: Math.min(index, 9) * 0.045,
        ease: EASE_STANDARD,
      }}
    >
      {children}
    </motion.div>
  );
}

export function NumberTicker({ value, className }: { value: number; className?: string }) {
  const reduce = useReducedMotion();
  const prevRef = useRef(value);
  const [display, setDisplay] = useState(value);

  useEffect(() => {
    if (reduce || prevRef.current === value) {
      prevRef.current = value;
      setDisplay(value);
      return;
    }
    const from = prevRef.current;
    prevRef.current = value;
    const controls = animate(from, value, {
      duration: DURATION_BASE,
      ease: EASE_EMPHASIZED,
      onUpdate: (latest) => setDisplay(Math.round(latest)),
    });
    return () => controls.stop();
  }, [reduce, value]);

  return <span className={className}>{display}</span>;
}

export function SentinelMark({
  live = false,
  className = "h-5 w-5",
}: {
  live?: boolean;
  className?: string;
}) {
  return (
    <span className="relative inline-flex items-center justify-center">
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        className={className}
        aria-hidden="true"
      >
        <path d="M12 2.5 4.5 5.8v5.5c0 4.7 3.2 8.9 7.5 10.2 4.3-1.3 7.5-5.5 7.5-10.2V5.8L12 2.5z" />
        <path d="m9.2 12.2 2 2 3.8-4" />
      </svg>
      {live && (
        <span
          aria-label="Live scan active"
          className="absolute -right-0.5 -top-0.5 flex h-2 w-2"
        >
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[var(--primary)] opacity-75" />
          <span className="relative inline-flex h-2 w-2 rounded-full bg-[var(--primary)]" />
        </span>
      )}
    </span>
  );
}
