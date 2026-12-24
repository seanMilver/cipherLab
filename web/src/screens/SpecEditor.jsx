// Screen 1 · Spec editor (FR-01, FR-02, FR-03). Placeholder: the real screen comes in a later step.
export default function SpecEditor({ info }) {
  return (
    <div className="card" style={{ flex: 1 }}>
      <h3>SPEC EDITOR</h3>
      <div className="content">
        <p>Write and edit a .cdsl spec, see the operations it defines and the compiler's errors.</p>
        <p className="note">Requirements: FR-01, FR-02, FR-03.</p>
      </div>
    </div>
  );
}
