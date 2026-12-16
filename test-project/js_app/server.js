// Intentionally vulnerable Node.js server code for Code Doctor evaluation.

const { exec } = require("child_process");

function lookupOrder(db, orderId) {
  // Bug 8: SQL injection via template literal
  return db.query(`SELECT * FROM orders WHERE id = ${orderId}`);
}

function listFolder(folderName) {
  // Bug 9: Command injection via child_process.exec
  exec("ls " + folderName);
}

module.exports = { lookupOrder, listFolder };
