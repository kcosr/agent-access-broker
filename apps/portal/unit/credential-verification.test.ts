import { describe, expect, test } from "vitest";
import type { ConnectionConsumer, ConnectionCredential } from "../src/types";
import { credentialNeedsAttention, credentialTone, directVerificationConsumers, jobVerificationConsumer, projectKeyConsumers, repositoryConsumers } from "../src/lib/credentials";

const gateway: ConnectionConsumer = { service: "inventory", displayName: "Inventory gateway", credentialVerificationSupported: false, credentialVerificationInputs: [] };
const git: ConnectionConsumer = { service: "git", displayName: "Git", credentialVerificationSupported: true, credentialVerificationInputs: ["repository"] };
const rest: ConnectionConsumer = { service: "gitlab", displayName: "GitLab REST", credentialVerificationSupported: true, credentialVerificationInputs: [] };
const sonar: ConnectionConsumer = { service: "sonarqube", displayName: "SonarQube", credentialVerificationSupported: true, credentialVerificationInputs: ["projectKey"] };
const cloudbees: ConnectionConsumer = {
  service: "cloudbees_ci",
  displayName: "CloudBees CI",
  credentialVerificationSupported: true,
  credentialVerificationInputs: ["controller", "job"],
  credentialVerificationControllers: ["team-ci"]
};
const saved: ConnectionCredential = {
  credentialId: "credential-1",
  connection: "example",
  ownerPrincipal: "casey",
  ownerKind: "user",
  profile: "example-token",
  label: null,
  credentialKind: "bearer_token",
  metadata: {}, expiration: "unknown" as const,
  status: "active",
  verificationStatus: "not_verified",
  createdAt: "2026-10-01T00:00:00Z",
  updatedAt: "2026-10-01T00:00:00Z",
  createdBy: "casey",
  updatedBy: "casey"
};

describe("credential verification eligibility", () => {
  test("an empty input list does not make an unsupported gateway verifiable", () => {
    expect(directVerificationConsumers([gateway])).toEqual([]);
    expect(repositoryConsumers([gateway])).toEqual([]);
  });

  test("chooses the matching verification form for each consumer", () => {
    const consumers = [gateway, git, rest, sonar, cloudbees];
    expect(directVerificationConsumers(consumers)).toEqual([rest]);
    expect(repositoryConsumers(consumers)).toEqual([git]);
    expect(projectKeyConsumers(consumers)).toEqual([sonar]);
    expect(jobVerificationConsumer(consumers)).toBe(cloudbees);
  });

  test("ineligible repository consumers and unrenderable forms do not acquire a direct Verify button", () => {
    expect(repositoryConsumers([{ ...git, credentialVerificationSupported: false }])).toEqual([]);
    expect(directVerificationConsumers([{ ...rest, credentialVerificationInputs: ["account"] }])).toEqual([]);
  });

  test("the project form requires an eligible consumer with only projectKey", () => {
    expect(projectKeyConsumers([
      { ...sonar, credentialVerificationSupported: false },
      { ...sonar, credentialVerificationInputs: ["projectKey", "account"] }
    ])).toEqual([]);
  });

  test("the job form requires both fields and an authorized controller", () => {
    for (const consumer of [
      { ...cloudbees, credentialVerificationSupported: false },
      { ...cloudbees, credentialVerificationInputs: ["job"] },
      { ...cloudbees, credentialVerificationInputs: ["controller", "job", "account"] },
      { ...cloudbees, credentialVerificationControllers: undefined },
      { ...cloudbees, credentialVerificationControllers: [] }
    ]) {
      expect(jobVerificationConsumer([consumer])).toBeUndefined();
      expect(credentialTone({ credential: saved, consumers: [consumer] })).toBe("neutral");
    }
  });

  test("an unchecked token needs attention when a consumer offers a portal check", () => {
    expect(credentialNeedsAttention({ credential: saved, consumers: [gateway] })).toBe(false);
    expect(credentialNeedsAttention({ credential: saved, consumers: [gateway, rest] })).toBe(true);
    expect(credentialNeedsAttention({ credential: saved, consumers: [git] })).toBe(true);
    expect(credentialNeedsAttention({ credential: saved, consumers: [sonar] })).toBe(true);
    expect(credentialNeedsAttention({ credential: saved, consumers: [cloudbees] })).toBe(true);
    expect(credentialNeedsAttention({ credential: null, consumers: [rest] })).toBe(false);
  });

  test("a failed check needs attention even when verification is now unavailable", () => {
    const credential = { ...saved, verificationStatus: "verification_failed" };
    expect(credentialNeedsAttention({ credential, consumers: [gateway] })).toBe(true);
  });

  test("badges use neutral tone for an unchecked token without a portal check", () => {
    expect(credentialTone({ credential: saved, consumers: [gateway] })).toBe("neutral");
    expect(credentialTone({ credential: saved, consumers: [rest] })).toBe("warning");
    expect(credentialTone({ credential: saved, consumers: [sonar] })).toBe("warning");
    expect(credentialTone({ credential: { ...saved, verificationStatus: "verification_failed" }, consumers: [gateway] })).toBe("danger");
    expect(credentialTone({ credential: { ...saved, verificationStatus: "upstream_verified" }, consumers: [rest] })).toBe("success");
  });
});
