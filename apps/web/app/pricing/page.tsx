import Link from "next/link";
import Image from "next/image";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { PLAN_LIMITS, type PlanName } from "@bug-meter/shared";

const descriptions: Record<PlanName, string> = {
  free: "For one small site and occasional reviews.",
  pro: "For teams reviewing several projects each month.",
  agency: "For agencies managing more projects and regular checks.",
};

const labels: Record<PlanName, string> = {
  free: "A place to start",
  pro: "More monthly room",
  agency: "Higher project capacity",
};

export default function PricingPage() {
  return (
    <main className="landing-shell pricing-page">
      <header className="site-nav">
        <Link href="/" className="brand-mark" aria-label="Bug Meter home"><Image className="brand-icon" src="/brand/bugmeter-mark.png" alt="" width={40} height={40} priority /><span>bug meter</span></Link>
        <nav className="nav-links" aria-label="Main navigation">
          <Link href="/">Overview</Link>
          <Link href="/login">Log in</Link>
          <div className="nav-auth"><Button label="Create account" variant="primary" size="sm" href="/signup" /></div>
        </nav>
      </header>

      <section className="pricing-intro" aria-labelledby="pricing-title">
        <p className="section-kicker">Plans</p>
        <Heading level={1} id="pricing-title" className="section-title">Choose the review capacity you need.</Heading>
        <p>Compare scan allowances and project limits. In this version, an administrator assigns plans; no payment is collected here.</p>
      </section>

      <section className="pricing-grid" aria-label="Plan comparison">
        {(Object.entries(PLAN_LIMITS) as Array<[PlanName, (typeof PLAN_LIMITS)[PlanName]]>).map(([name, limits]) => (
          <div className="pricing-card" key={name}>
            <Card padding={5}>
              <div className="pricing-card-top">
                <div><p className="pricing-plan-type">{labels[name]}</p><Heading level={2} className="pricing-name">{name}</Heading></div>
                {name === "pro" && <Badge label="Pro" variant="green" />}
              </div>
              <p className="pricing-description">{descriptions[name]}</p>
              <dl className="pricing-limits">
                <div><dt>Scans per period</dt><dd>{limits.scansPerMonth}</dd></div>
                <div><dt>Projects</dt><dd>{limits.maxProjects}</dd></div>
                <div><dt>Pages per public scan</dt><dd>{limits.maxPagesPerScan}</dd></div>
                <div><dt>Concurrent scans</dt><dd>{limits.maxConcurrentScans}</dd></div>
              </dl>
              <Button label="Create account" variant={name === "pro" ? "primary" : "secondary"} href="/signup" width="100%" />
            </Card>
          </div>
        ))}
      </section>
      <p className="pricing-note">Need help choosing? <Link href="/signup">Create an account</Link> and an administrator can assign an appropriate plan.</p>
    </main>
  );
}
