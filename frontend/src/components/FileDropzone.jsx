import React, { useRef, useState } from "react";
import { CheckCircle2, UploadCloud } from "lucide-react";

export default function FileDropzone({
  onFiles,
  multiple = false,
  accept,
  title = "Klik untuk memilih file",
  subtitle = "atau seret file ke kotak ini",
  filledLabel,
  buttonText = "Pilih File",
}) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);

  const handleFiles = (fileList) => {
    if (!fileList || fileList.length === 0) return;
    const arr = Array.from(fileList);
    onFiles(multiple ? arr : arr[0]);
  };

  return (
    <div
      role="button"
      tabIndex={0}
      className={`dropzone ${dragging ? "drag" : ""} ${filledLabel ? "filled" : ""}`}
      onClick={() => inputRef.current?.click()}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          inputRef.current?.click();
        }
      }}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        handleFiles(e.dataTransfer.files);
      }}
    >
      <input
        ref={inputRef}
        type="file"
        multiple={multiple}
        accept={accept}
        style={{ display: "none" }}
        onChange={(e) => {
          handleFiles(e.target.files);
          e.target.value = "";
        }}
      />
      {filledLabel ? <CheckCircle2 size={36} color="#059669" /> : <UploadCloud size={36} color="#4f46e5" />}
      <div className="dropzone-title">{filledLabel || title}</div>
      {!filledLabel && <span className="btn btn-primary btn-sm" style={{ pointerEvents: "none" }}>{buttonText}</span>}
      <div className="dropzone-sub">{filledLabel ? "Klik untuk mengganti file" : subtitle}</div>
    </div>
  );
}
