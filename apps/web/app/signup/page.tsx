import Link from "next/link";
import Image from "next/image";
import { AuthForm } from "../auth-form";

export default function SignupPage() {
  return (
    <main className="auth-page">
      <section className="auth-story" aria-label="About Bug Meter">
        <Link href="/" className="brand-mark"><Image className="brand-icon" src="/brand/bugmeter-mark.png" alt="" width={40} height={40} priority /><span>bug meter</span></Link>
        <div className="auth-story-copy">
          <p className="hero-kicker">Start with a clear picture</p>
          <h1>Make every website fix count.</h1>
          <p>Bring your projects and quality checks into one calm, useful workspace.</p>
        </div>
        <span className="auth-story-foot">A focused next step beats another long checklist.</span>
      </section>
      <section className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-panel-inner">
          <p className="section-kicker">Get started</p>
          <h2 id="auth-title">Create your account</h2>
          <p className="auth-description">Start keeping track of your website quality and reviews.</p>
          <AuthForm mode="signup" />
          <p className="auth-switch">Already have an account? <Link href="/login">Log in</Link></p>
        </div>
      </section>
    </main>
  );
}
