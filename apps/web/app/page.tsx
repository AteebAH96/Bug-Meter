import Link from "next/link";
import Image from "next/image";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";

const checks = [
  { label: "Performance", value: 88 },
  { label: "Accessibility", value: 94 },
  { label: "Search", value: 76 },
  { label: "Security", value: 81 },
];

export default function Home() {
  return (
    <main className="landing-shell">
      <header className="site-nav">
        <Link href="/" className="brand-mark" aria-label="Bug Meter home">
          <Image className="brand-icon" src="/brand/bugmeter-mark.png" alt="" width={40} height={40} priority />
          <span>bug meter</span>
        </Link>
        <nav className="nav-links" aria-label="Main navigation">
          <Link href="/pricing">Plans</Link>
          <Link href="/login">Log in</Link>
          <div className="nav-auth">
            <Button label="Create account" variant="primary" size="sm" href="/signup" />
          </div>
        </nav>
      </header>

      <section className="hero" aria-labelledby="hero-title">
        <div className="hero-copy">
          <p className="hero-kicker">Website quality, made clear</p>
          <Heading level={1} id="hero-title" className="hero-title">
            Know what your site needs <em>next.</em>
          </Heading>
          <Text as="p" type="large" className="hero-description">
            Get a clear, evidence-backed review of the issues affecting your website, with practical fixes ordered by impact.
          </Text>
          <div className="hero-actions">
            <Button label="Start your first review" variant="primary" size="lg" href="/signup" endContent={<span aria-hidden="true">↗</span>} />
            <Button label="See plans" variant="secondary" size="lg" href="/pricing" />
          </div>
          <div className="trust-line" aria-label="Review includes">
            <span>Mobile and desktop</span>
            <span>Actionable findings</span>
            <span>Evidence included</span>
          </div>
        </div>

        <div className="report-shell" aria-label="Sample Bug Meter report preview">
          <div className="report-window">
            <div className="window-bar" aria-hidden="true">
              <span className="window-dot" /><span className="window-dot" /><span className="window-dot" />
              <span className="window-address">yourwebsite.com</span>
            </div>
            <div className="report-content">
              <div className="report-overline">
                <div>
                  <p className="report-label">Website review</p>
                  <h2>Overall quality</h2>
                </div>
                <Badge label="Sample report" variant="neutral" />
              </div>

              <div className="report-score-row">
                <div className="score-ring" role="img" aria-label="Sample score: 82 out of 100">
                  <span className="score-value">82</span>
                </div>
                <div>
                  <p className="score-caption">A solid starting point</p>
                  <p className="score-note">A quick read across the areas that shape a useful website experience.</p>
                </div>
              </div>

              <div className="score-bars" aria-label="Sample category scores">
                {checks.map((check) => (
                  <div className="score-item" key={check.label}>
                    <div className="score-meta"><span>{check.label}</span><strong>{check.value}</strong></div>
                    <div className="score-track" aria-hidden="true"><span style={{ width: `${check.value}%` }} /></div>
                  </div>
                ))}
              </div>

              <div className="report-findings" aria-label="Sample findings">
                <div className="finding"><span className="finding-mark" aria-hidden="true">!</span><span>Compress the largest hero image</span></div>
                <div className="finding"><span className="finding-mark good" aria-hidden="true">✓</span><span>Page structure is easy to navigate</span></div>
              </div>
              <p className="report-foot">Example scores shown for illustration.</p>
            </div>
          </div>
        </div>
      </section>

      <section className="signal-row" aria-label="Review coverage">
        <div className="signal"><strong>Performance</strong><span>Load speed and key signals</span></div>
        <div className="signal"><strong>Accessibility</strong><span>Barriers people can hit</span></div>
        <div className="signal"><strong>Search visibility</strong><span>Metadata and page structure</span></div>
        <div className="signal"><strong>Security checks</strong><span>Safer, verified review steps</span></div>
      </section>

      <section className="steps-section" aria-labelledby="steps-title">
        <div className="section-heading">
          <div>
            <p className="section-kicker">From scan to next step</p>
            <Heading level={2} id="steps-title" className="section-title">A review you can act on.</Heading>
          </div>
          <p className="section-aside">See what was checked, where an issue appears, and what to fix first.</p>
        </div>
        <div className="steps">
          <article className="step"><span className="step-number">01</span><h3>Add your website</h3><p>Choose a website and start a review across its key pages.</p></article>
          <article className="step"><span className="step-number">02</span><h3>See the evidence</h3><p>Review findings with page context, screenshots, and clear status.</p></article>
          <article className="step"><span className="step-number">03</span><h3>Fix what matters</h3><p>Use the prioritized list to turn a scan into practical improvements.</p></article>
        </div>
      </section>

      <section className="final-cta" aria-label="Start a website review">
        <div><h2>Make your next fix a clear one.</h2><p>Start a review and see what deserves your attention.</p></div>
        <Button label="Create your account" variant="secondary" size="lg" href="/signup" />
      </section>

      <footer className="site-footer">
        <span>© 2026 Bug Meter</span>
        <div className="footer-links"><Link href="/pricing">Plans</Link><Link href="/login">Log in</Link><Link href="/signup">Create account</Link></div>
      </footer>
    </main>
  );
}
