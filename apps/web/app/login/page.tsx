import Link from "next/link";
import Image from "next/image";
import { AuthForm } from "../auth-form";

export default function LoginPage() {
  return (
    <main className="auth-page">
      <section className="auth-story" aria-label="About Bug Meter">
        <Link href="/" className="brand-mark"><Image className="brand-icon" src="/brand/bugmeter-mark.png" alt="" width={40} height={40} priority /><span>bug meter</span></Link>
        <div className="auth-story-copy">
          <p className="hero-kicker">A clearer view of your website</p>
          <h1>Know what needs attention.</h1>
          <p>Keep your reviews, findings, and next steps together in one place.</p>
        </div>
        <span className="auth-story-foot">Website reviews with evidence and direction.</span>
      </section>
      <section className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-panel-inner">
          <p className="section-kicker">Welcome back</p>
          <h2 id="auth-title">Log in to Bug Meter</h2>
          <p className="auth-description">Sign in to continue to your projects and recent reviews.</p>
          <AuthForm mode="login" />
          <p className="auth-switch">New to Bug Meter? <Link href="/signup">Create an account</Link></p>
        </div>
      </section>
    </main>
  );
}
