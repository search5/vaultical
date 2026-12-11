import { Input } from "@app/components/v3";
import { AppConnection } from "@app/hooks/api/appConnections/enums";
import { useListAppConnections } from "@app/hooks/api/appConnections/queries";

export type TObjectStorageType = "default" | "external" | "s3-compatible" | "azure-blob";

export type TObjectStorageValue = {
  type: TObjectStorageType;
  appConnectionId: string;
  bucket: string;
  region: string;
  keyPrefix: string;
};

export const EMPTY_OBJECT_STORAGE_VALUE: TObjectStorageValue = {
  type: "default",
  appConnectionId: "",
  bucket: "",
  region: "us-east-1",
  keyPrefix: ""
};

const TYPE_LABEL: Record<TObjectStorageType, string> = {
  default: "Instance storage",
  external: "AWS S3 bucket",
  "s3-compatible": "S3-compatible (MinIO, RustFS)",
  "azure-blob": "Azure Blob Storage"
};

const CONNECTION_APP: Record<Exclude<TObjectStorageType, "default">, AppConnection> = {
  external: AppConnection.AWS,
  "s3-compatible": AppConnection.S3Compatible,
  "azure-blob": AppConnection.AzureBlobStorage
};

export const toObjectStorageBody = (value: TObjectStorageValue) => ({
  recordingStorageType: value.type,
  storageAppConnectionId: value.type === "default" ? null : value.appConnectionId || null,
  storageBucket: value.type === "default" ? null : value.bucket || null,
  storageRegion: value.type === "external" ? value.region || null : null,
  storageKeyPrefix: value.type === "default" ? null : value.keyPrefix || null
});

export const ObjectStorageFields = ({
  value,
  onChange
}: {
  value: TObjectStorageValue;
  onChange: (value: TObjectStorageValue) => void;
}) => {
  const { data: connections = [] } = useListAppConnections();
  const isDefault = value.type === "default";
  const connectionApp = value.type === "default" ? null : CONNECTION_APP[value.type];
  const candidates = connections.filter((connection) => connection.app === connectionApp);

  return (
    <div className="flex flex-wrap gap-2" data-testid="object-storage-fields">
      <select
        aria-label="Storage type"
        className="h-9 rounded-md border border-border bg-container px-2 text-xs text-foreground"
        value={value.type}
        onChange={(e) =>
          onChange({ ...value, type: e.target.value as TObjectStorageType, appConnectionId: "" })
        }
      >
        {(Object.keys(TYPE_LABEL) as TObjectStorageType[]).map((type) => (
          <option key={type} value={type}>
            {TYPE_LABEL[type]}
          </option>
        ))}
      </select>
      {!isDefault && (
        <>
          <select
            aria-label="App connection"
            className="h-9 rounded-md border border-border bg-container px-2 text-xs text-foreground"
            value={value.appConnectionId}
            onChange={(e) => onChange({ ...value, appConnectionId: e.target.value })}
          >
            <option value="">Select a connection</option>
            {candidates.map((connection) => (
              <option key={connection.id} value={connection.id}>
                {connection.name}
              </option>
            ))}
          </select>
          <Input
            placeholder={value.type === "azure-blob" ? "Container" : "Bucket"}
            value={value.bucket}
            onChange={(e) => onChange({ ...value, bucket: e.target.value })}
            className="w-44"
          />
          {value.type === "external" && (
            <Input
              placeholder="Region"
              value={value.region}
              onChange={(e) => onChange({ ...value, region: e.target.value })}
              className="w-28"
            />
          )}
          <Input
            placeholder="Key prefix (optional)"
            value={value.keyPrefix}
            onChange={(e) => onChange({ ...value, keyPrefix: e.target.value })}
            className="w-44"
          />
        </>
      )}
    </div>
  );
};
