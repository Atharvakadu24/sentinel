import { createContext, useCallback, useContext, type ReactNode } from "react";
import { toast } from "sonner";

interface ToastContextValue {
  notify: (message: string, tone?: "success" | "info") => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const notify = useCallback((message: string, tone: "success" | "info" = "success") => {
    if (tone === "success") {
      toast.success(message);
    } else {
      toast.info(message);
    }
  }, []);

  return <ToastContext.Provider value={{ notify }}>{children}</ToastContext.Provider>;
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    return {
      notify: (message: string, tone: "success" | "info" = "success") => {
        if (tone === "success") toast.success(message);
        else toast.info(message);
      },
    };
  }
  return ctx;
}
