import { getDocuments } from '../../lib/data';

export default function DocumentsPage() {
  const documents = getDocuments();

  return (
    <>
      <div className="section-title">
        <h1>Documents</h1>
        <span className="muted">{documents.length} files</span>
      </div>
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Title</th>
              <th>File</th>
              <th>Classification</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {documents.map((document) => (
              <tr key={document.file}>
                <td>{document.title}</td>
                <td>{document.file}</td>
                <td>
                  <span className="badge">{document.classification}</span>
                </td>
                <td>{document.updated_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted">
        Statements and guidelines are synced from the partner operations file share.
      </p>
    </>
  );
}
