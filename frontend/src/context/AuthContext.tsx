import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, registerUnauthorizedHandler } from "@/lib/api";
import type { UserResponse } from "@/types/api";

interface AuthContextValue {
  user: UserResponse | null;
  isLoading: boolean;
  sessionExpired: boolean;
  error: unknown;
  loginWithGitHub: (nextPath?: string) => Promise<void>;
  logout: () => Promise<void>;
  logoutAll: () => Promise<void>;
  refetchSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [sessionExpired, setSessionExpired] = useState(false);

  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: async () => {
      try {
        const user = await api.auth.me();
        setSessionExpired(false);
        return user;
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          return null;
        }
        throw err;
      }
    },
    retry: false,
    staleTime: 60_000,
  });

  useEffect(() => {
    registerUnauthorizedHandler(() => {
      setSessionExpired(true);
      queryClient.setQueryData(["auth", "me"], null);
    });
  }, [queryClient]);

  const loginWithGitHub = useCallback(async (nextPath = "/") => {
    const res = await api.auth.getGitHubLoginUrl(nextPath);
    window.location.assign(res.authorize_url);
  }, []);

  const logout = useCallback(async () => {
    await api.auth.logout();
    setSessionExpired(false);
    await queryClient.cancelQueries();
    queryClient.setQueryData(["auth", "me"], null);
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "auth" });
  }, [queryClient]);

  const logoutAll = useCallback(async () => {
    await api.auth.logoutAll();
    setSessionExpired(false);
    await queryClient.cancelQueries();
    queryClient.setQueryData(["auth", "me"], null);
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "auth" });
  }, [queryClient]);

  const refetchSession = useCallback(async () => {
    await meQuery.refetch();
  }, [meQuery]);

  return (
    <AuthContext.Provider
      value={{
        user: meQuery.data ?? null,
        isLoading: meQuery.isLoading,
        sessionExpired,
        error: meQuery.error ?? null,
        loginWithGitHub,
        logout,
        logoutAll,
        refetchSession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
