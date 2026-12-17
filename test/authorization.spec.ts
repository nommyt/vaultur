import { SELF } from "cloudflare:test"
import { env } from "cloudflare:workers"
import { eq } from "drizzle-orm"
import { expect, it } from "vitest"

import { basicClaims, encodeJwt } from "../src/auth/jwt"
import { collectionsGroups, createDb, usersOrganizations } from "../src/db"
import { MembershipStatus, MembershipType } from "../src/shared"
import { api, login, registerAndLogin, registerUser, TEST_USER, type LoginResult } from "./helpers"

const db = createDb(env.VAULTUR_DB)
async function request(token: string, method: string, path: string, body?: unknown) {
	const res = await api(token, method, path, body)
	expect(res.status, path).toBe(200)
	return res.json() as Promise<Record<string, any>>
}

async function organization(token: string) {
	const { id } = await request(token, "POST", "/api/organizations", {
		name: "Private",
		billingEmail: TEST_USER.email,
		key: "2.key",
		collectionName: "2.default",
		keys: { publicKey: "pub", encryptedPrivateKey: "priv" }
	})
	const path = "/api/organizations/" + id
	const { data } = await request(token, "GET", path + "/collections")
	return { id, path, col: data[0].id }
}

async function accounts() {
	const { access_token: owner } = await registerAndLogin()
	const email = "second@vaultur.dev"
	await registerUser({ email })
	const { access_token: other } = (await (
		await login(email, TEST_USER.masterPasswordHash, { deviceIdentifier: "other" })
	).json()) as LoginResult
	const { id: userUuid } = await request(other, "GET", "/api/accounts/profile")
	const org = await organization(owner)
	async function join(atype: MembershipType, accessAll = false) {
		const uuid = crypto.randomUUID()
		await db.insert(usersOrganizations).values({
			uuid,
			userUuid,
			orgUuid: org.id,
			atype,
			accessAll,
			akey: "2.key",
			status: MembershipStatus.Confirmed
		})
		return uuid
	}
	return { owner, other, org, join }
}

it("requires membership for organization keys and ownership for personal admin reads", async () => {
	const { owner, other, org, join } = await accounts()
	const cipher = await request(owner, "POST", "/api/ciphers", {
		type: 1,
		name: "2.personal",
		login: {}
	})
	const path = "/api/ciphers/" + cipher.id + "/admin"
	expect((await api(other, "GET", path)).status).toBe(404)
	expect((await request(owner, "GET", path)).id).toBe(cipher.id)
	for (const suffix of ["/keys", "/public-key"])
		expect((await api(other, "GET", org.path + suffix)).status).toBe(404)
	const uuid = await join(MembershipType.User)
	expect(await request(other, "GET", org.path + "/keys")).toEqual({
		object: "organizationPublicKey",
		publicKey: "pub"
	})
	await db
		.update(usersOrganizations)
		.set({ status: MembershipStatus.Invited, atype: MembershipType.Admin })
		.where(eq(usersOrganizations.uuid, uuid))
	expect(await request(other, "GET", org.path + "/keys")).toEqual({
		object: "organizationPublicKey",
		publicKey: "pub"
	})
	await db
		.update(usersOrganizations)
		.set({ status: MembershipStatus.Revoked })
		.where(eq(usersOrganizations.uuid, uuid))
	for (const suffix of ["/keys", "/public-key"])
		expect((await api(other, "GET", org.path + suffix)).status).toBe(404)
	await db
		.update(usersOrganizations)
		.set({ status: MembershipStatus.Confirmed, atype: MembershipType.User })
		.where(eq(usersOrganizations.uuid, uuid))
	expect((await request(other, "GET", org.path + "/public-key")).publicKey).toBe("pub")
	for (const path of [
		org.path + "/details",
		"/api/ciphers/organization-details?organizationId=" + org.id
	]) {
		expect((await api(other, "GET", path)).status).toBe(404)
		expect((await request(owner, "GET", path)).object).toBe("list")
	}
})

it("checks every collection before allowing manager changes", async () => {
	const { owner, other, org, join } = await accounts()
	const member = await join(MembershipType.Manager)
	const path = org.path + "/collections"
	const managed = await request(owner, "POST", path, {
		name: "2.managed",
		users: [{ id: member, manage: true }]
	})
	expect(
		(await api(owner, "PUT", path + "/" + org.col + "/users", [{ id: member, manage: false }]))
			.status
	).toBe(200)
	const restricted = path + "/" + org.col
	for (const [method, url, body] of [
		["GET", restricted + "/users", undefined],
		["PUT", restricted + "/users", []],
		["PUT", restricted, { name: "2.changed" }],
		[
			"POST",
			path + "/bulk-access",
			{ collectionIds: [managed.id, org.col], users: [{ id: member, manage: false }] }
		],
		["POST", path + "/bulk-delete", { ids: [managed.id, org.col] }],
		["DELETE", restricted, undefined]
	] as const)
		expect((await api(other, method, url, body)).status).toBe(400)
	expect((await request(other, "PUT", path + "/" + managed.id, { name: "2.renamed" })).name).toBe(
		"2.renamed"
	)
	expect((await api(other, "GET", org.path + "/details")).status).toBe(404)
})

it("rejects foreign group links in both directions and ignores legacy links", async () => {
	const { owner, other, org, join } = await accounts()
	const member = await join(MembershipType.Manager)
	const second = await organization(other)
	const { data } = await request(other, "GET", second.path + "/users")
	const group = await request(other, "POST", second.path + "/groups", {
		name: "local",
		users: [data[0].id]
	})
	expect(
		(
			await api(other, "PUT", second.path + "/groups/" + group.id, {
				name: "foreign",
				collections: [{ id: org.col, manage: true }]
			})
		).status
	).toBe(404)
	const colPath = org.path + "/collections/" + org.col
	expect((await api(owner, "PUT", colPath, { groups: [{ id: group.id }] })).status).toBe(404)
	await db
		.insert(collectionsGroups)
		.values({ groupsUuid: group.id, collectionsUuid: org.col, manage: true })
	const cipher = await request(owner, "POST", "/api/ciphers/create", {
		cipher: { type: 1, name: "2.private", login: {}, organizationId: org.id },
		collectionIds: [org.col]
	})
	const path = "/api/ciphers/" + cipher.id
	expect((await api(other, "GET", path)).status).toBe(404)
	expect((await api(other, "GET", colPath + "/users")).status).toBe(400)
	expect((await request(other, "GET", org.path + "/collections/details")).data).toEqual([])
	await request(owner, "POST", org.path + "/groups", {
		name: "legitimate",
		users: [member],
		collections: [{ id: org.col, manage: true }]
	})
	expect((await request(other, "GET", path)).id).toBe(cipher.id)
	expect((await api(other, "GET", colPath + "/users")).status).toBe(200)
})

it("reserves organization purge for owners", async () => {
	const { owner, other, org, join } = await accounts()
	const uuid = await join(MembershipType.Admin)
	const purge = (token: string) =>
		api(token, "POST", "/api/ciphers/purge?organizationId=" + org.id, {
			masterPasswordHash: TEST_USER.masterPasswordHash
		})
	expect((await purge(other)).status).toBe(400)
	await db
		.update(usersOrganizations)
		.set({ atype: MembershipType.User, accessAll: true })
		.where(eq(usersOrganizations.uuid, uuid))
	expect((await purge(other)).status).toBe(400)
	expect((await purge(owner)).status).toBe(200)
})

it("requires a signed pending emergency invitation when registration is closed", async () => {
	const { access_token } = await registerAndLogin()
	const email = "invited@vaultur.dev"
	const { id } = await request(access_token, "POST", "/api/emergency-access/invite", {
		email,
		type: 0,
		waitTimeDays: 1
	})
	const admin = (path: string) =>
		api("vaultur-test-admin-token", "POST", "/admin/config" + path, { signups_allowed: false })
	expect((await admin("")).status).toBe(200)
	try {
		const register = (token: string) =>
			SELF.fetch("https://vault.test/identity/accounts/register", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					...TEST_USER,
					email,
					acceptEmergencyAccessId: id,
					acceptEmergencyAccessInviteToken: token
				})
			})
		expect((await registerUser({ email })).status).toBe(400)
		expect((await register("invalid")).status).toBe(400)
		const signed = await encodeJwt(
			env.JWT_SECRET,
			basicClaims({
				domain: "https://vault.test",
				kind: "emergencyaccessinvite",
				sub: id,
				ttlSeconds: 60,
				extra: { email, emer_id: id }
			})
		)
		expect((await register(signed)).status).toBe(200)
	} finally {
		await admin("/delete")
	}
})
