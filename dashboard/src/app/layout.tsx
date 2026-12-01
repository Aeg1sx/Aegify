import type { Metadata } from "next";
import { getTranslator } from "@/lib/i18n-server";
import { LocaleProvider } from "@/components/locale-provider";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import "./globals.css";
import "./console.css";
import { Sidebar } from "@/components/sidebar";
import { SessionProvider } from "next-auth/react";

export async function generateMetadata(): Promise<Metadata> {
  const { t } = await getTranslator();
  return { title: "Aegify", description: t("Security findings dashboard for Aegify scanner") };
}

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const { locale, t } = await getTranslator();
  return (
    <html lang={locale} suppressHydrationWarning>
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `(function(){try{var t=localStorage.getItem('theme');if(t==='dark')document.documentElement.classList.add('dark')}catch(e){}})()`,
          }}
        />
      </head>
      <body
        className={`${GeistSans.variable} ${GeistMono.variable} antialiased`}
      >
        <LocaleProvider locale={locale}><SessionProvider>
          <a href="#workspace" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-background focus:p-3">{t("Skip to workspace")}</a>
          <div className="flex h-dvh flex-col md:flex-row">
            <Sidebar />
            <main id="workspace" tabIndex={-1} className="min-h-0 min-w-0 flex-1 overflow-auto">
              <div className="mx-auto max-w-[1600px] p-4 sm:p-6 lg:p-8">{children}</div>
            </main>
          </div>
        </SessionProvider></LocaleProvider>
      </body>
    </html>
  );
}
