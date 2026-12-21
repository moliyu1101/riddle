"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { AppShell } from "@/components/app-shell";
import { CreateTaskProvider } from "@/components/create-task-provider";
import { auth } from "@/lib/auth";

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  const [authed, setAuthed] = React.useState(false);

  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
    } else {
      auth.clearToken();
      window.location.href = "/login";
    }
  }, []);

  if (!authed) return null;

  return (
    <CreateTaskProvider>
      <AppShell>{children}</AppShell>
    </CreateTaskProvider>
  );
}
