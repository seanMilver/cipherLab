// Screen 2 · Reference tests (FR-04, FR-05). Placeholder: the real screen comes in a later step.
export default function ReferenceTests({ info }) {
  return (
    <div className="card" style={{ flex: 1 }}>
      <h3>REFERENCE TESTS</h3>
      <div className="content">
        <p>Run the NIST ACVP vectors and your own test cases, and see the match report case by case.</p>
        <p className="note">Requirements: FR-04, FR-05.</p>
      </div>
    </div>
  );
}
