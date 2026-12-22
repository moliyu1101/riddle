"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { AppShell } from "@/components/app-shell";
import { CreateTaskProvider } from "@/components/create-task-provider";
import { auth } from "@/lib/auth";

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  const [authed, setAuthed] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    auth.verifyServerAuth().then(({ authRequired, authenticated }) => {
      if (cancelled) return;
      if (authRequired && !authenticated) {
        auth.clearToken(true);
        const from = encodeURIComponent(window.location.pathname + window.location.search);
        window.location.replace(`/login?from=${from}`);
        return;
      }
      setAuthed(true);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (!authed) return null;

  return (
    <CreateTaskProvider>
      <AppShell>{children}</AppShell>
    </CreateTaskProvider>
  );
}
