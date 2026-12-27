import xml from "@xmpp/xml";
import {
  normalizeSendMessageInput,
  type SendMessageInput,
} from "./messages.js";

export function buildMessageStanza(input: SendMessageInput, id: string) {
  const normalized = normalizeSendMessageInput(input);
  const children = [];

  if (normalized.kind === "mail") {
    children.push(xml("subject", {}, normalized.subject!));
  }
  children.push(xml("body", {}, normalized.body));

  return xml(
    "message",
    {
      id,
      to: normalized.to,
      type: normalized.kind === "group" ? "groupchat" : "normal",
    },
    ...children
  );
}
