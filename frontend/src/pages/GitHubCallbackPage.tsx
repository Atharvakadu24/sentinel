import { useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "@/lib/api";
import { ErrorAlert, LoadingState } from "@/components/ui/StateViews";

export function GitHubCallbackPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [error, setError] = useState<unknown>(null);
  const startedRef = useRef(false);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;

    const state = searchParams.get("state");
    const rawInstId = searchParams.get("installation_id");
    const setupAction = searchParams.get("setup_action") ?? undefined;
    const installationId = rawInstId ? Number.parseInt(rawInstId, 10) : NaN;

    if (!state || Number.isNaN(installationId) || installationId <= 0) {
      setError(new Error("Missing or invalid GitHub App callback parameters."));
      return;
    }

    api.github
      .completeInstallCallback({
        state,
        installation_id: installationId,
        setup_action: setupAction,
      })
      .then(() => {
        navigate("/projects", { replace: true });
      })
      .catch((err) => {
        setError(err);
      });
  }, [navigate, searchParams]);

  if (error !== null) {
    return (
      <div className="mx-auto max-w-lg py-12">
        <ErrorAlert error={error} />
      </div>
    );
  }

  return <LoadingState label="Completing GitHub App installation..." />;
}
